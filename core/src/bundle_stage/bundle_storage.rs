use {
    crate::{
        banking_stage::{
            scheduler_messages::MaxAge,
            transaction_scheduler::{
                receive_and_buffer::{PacketHandlingError, TransactionViewReceiveAndBuffer},
                transaction_state_container::{
                    RuntimeTransactionView, StateContainer, TransactionViewStateContainer,
                },
            },
        },
        bundle_stage::bundle_account_locker::BundleAccountLocker,
        packet_bundle::VerifiedPacketBundle,
    },
    ahash::HashSet,
    smallvec::SmallVec,
    solana_clock::Slot,
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    solana_runtime_transaction::transaction_meta::TransactionMeta,
    solana_svm_transaction::svm_message::{SVMMessage, SVMStaticMessage},
    solana_system_interface::instruction::SystemInstruction,
    std::{
        cmp::Ordering,
        collections::{BinaryHeap, VecDeque},
    },
};

const SYSTEM_TRANSFER_TAG: [u8; 4] = 2u32.to_le_bytes();
const SYSTEM_TRANSFER_LEN: usize = 12;
const SYSTEM_TRANSFER_WITH_SEED_TAG: [u8; 4] = 11u32.to_le_bytes();

#[derive(Debug, PartialEq, Eq)]
pub enum BundleStorageError {
    EmptyBatch,
    ContainerFull,
    PacketMarkedDiscard(usize),
    PacketFilterError((PacketHandlingError, usize /* packet index */)),
    BundleTooLarge,
    DuplicateTransaction,
}

struct BundleTransactionId {
    container_ids: SmallVec<[usize; 5]>,
    message_hashes: SmallVec<[Hash; 5]>,
    hashes_tracked: bool,
    reward_lamports: u64,
    sequence: u64,
}

impl PartialEq for BundleTransactionId {
    fn eq(&self, other: &Self) -> bool {
        self.reward_lamports == other.reward_lamports && self.sequence == other.sequence
    }
}

impl Eq for BundleTransactionId {}

impl PartialOrd for BundleTransactionId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BundleTransactionId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.reward_lamports
            .cmp(&other.reward_lamports)
            .then_with(|| other.sequence.cmp(&self.sequence))
    }
}

pub struct BundleStorageEntry {
    pub container_ids: SmallVec<[usize; 5]>,
    pub transactions: SmallVec<[RuntimeTransactionView; 5]>,
    pub max_ages: SmallVec<[MaxAge; 5]>,
    message_hashes: SmallVec<[Hash; 5]>,
    hashes_tracked: bool,
    reward_lamports: u64,
    sequence: u64,
}

impl BundleStorageEntry {
    pub(crate) fn priority_key(&self) -> (u64, std::cmp::Reverse<u64>) {
        (self.reward_lamports, std::cmp::Reverse(self.sequence))
    }

    pub(crate) fn tracked_hashes(&self) -> &[Hash] {
        if self.hashes_tracked {
            &self.message_hashes
        } else {
            &[]
        }
    }

    pub(crate) fn mark_hashes_untracked(&mut self) {
        self.hashes_tracked = false;
    }
}

/// Computes explicit `SystemInstruction::Transfer` / `TransferWithSeed` lamports sent to
/// any writable Jito tip account by `tx`.
fn explicit_tip_lamports(tx: &RuntimeTransactionView, tip_accounts: &HashSet<Pubkey>) -> u64 {
    if tip_accounts.is_empty() {
        return 0;
    }
    let account_keys = tx.account_keys();
    if !account_keys.iter().any(|k| tip_accounts.contains(k)) {
        return 0;
    }
    let system_program = solana_sdk_ids::system_program::id();
    let mut tip = 0u64;
    for (program_id, ix) in tx.program_instructions_iter() {
        if *program_id != system_program {
            continue;
        }
        if ix.data.len() >= SYSTEM_TRANSFER_LEN && ix.data[..4] == SYSTEM_TRANSFER_TAG {
            let (Some(&from_idx), Some(&dest_idx)) = (ix.accounts.first(), ix.accounts.get(1))
            else {
                continue;
            };
            let (from_idx, dest_idx) = (usize::from(from_idx), usize::from(dest_idx));
            if from_idx != dest_idx
                && tx.is_signer(from_idx)
                && tx.is_writable(from_idx)
                && tx.is_writable(dest_idx)
                && account_keys
                    .get(dest_idx)
                    .is_some_and(|dest| tip_accounts.contains(dest))
            {
                let lamports = u64::from_le_bytes(ix.data[4..12].try_into().unwrap());
                tip = tip.saturating_add(lamports);
            }
        } else if ix.data.starts_with(&SYSTEM_TRANSFER_WITH_SEED_TAG)
            && let Ok(SystemInstruction::TransferWithSeed { lamports, .. }) =
                bincode::deserialize::<SystemInstruction>(ix.data)
        {
            let (Some(&from_idx), Some(&base_idx), Some(&dest_idx)) =
                (ix.accounts.first(), ix.accounts.get(1), ix.accounts.get(2))
            else {
                continue;
            };
            let (from_idx, base_idx, dest_idx) = (
                usize::from(from_idx),
                usize::from(base_idx),
                usize::from(dest_idx),
            );
            if from_idx != dest_idx
                && tx.is_writable(from_idx)
                && tx.is_signer(base_idx)
                && tx.is_writable(dest_idx)
                && account_keys
                    .get(dest_idx)
                    .is_some_and(|dest| tip_accounts.contains(dest))
            {
                tip = tip.saturating_add(lamports);
            }
        }
    }
    tip
}

/// Bundle storage has a priority heap for unprocessed bundles (ordered by explicit Jito tip
/// plus priority fee, with FIFO tie-breaking) and a deque for bundles that exceeded the cost
/// model and need to get retried next slot.
pub struct BundleStorage {
    last_slot: Slot,
    next_sequence: u64,
    transaction_capacity: usize,
    transaction_view_state_container: TransactionViewStateContainer,
    unprocessed_bundles: BinaryHeap<BundleTransactionId>,
    // Storage for bundles that exceeded the cost model for the slot they were last attempted
    // execution on
    cost_model_buffered_bundles: VecDeque<BundleTransactionId>,
    tip_accounts: HashSet<Pubkey>,
    bundle_account_locker: Option<BundleAccountLocker>,
}

fn remove_ids(container: &mut TransactionViewStateContainer, container_ids: &[usize]) {
    for container_id in container_ids {
        container.remove_by_id(*container_id);
    }
}

impl BundleStorage {
    const MAX_PACKETS_PER_BUNDLE: usize = 5;

    #[cfg(test)]
    pub fn with_capacity(transaction_capacity: usize) -> Self {
        Self::with_capacity_and_config(transaction_capacity, HashSet::default(), None)
    }

    pub fn with_capacity_and_config(
        transaction_capacity: usize,
        tip_accounts: HashSet<Pubkey>,
        bundle_account_locker: Option<BundleAccountLocker>,
    ) -> Self {
        Self {
            last_slot: Slot::default(),
            next_sequence: 0,
            transaction_capacity,
            transaction_view_state_container: TransactionViewStateContainer::with_capacity(
                transaction_capacity,
            ),
            unprocessed_bundles: BinaryHeap::with_capacity(transaction_capacity),
            cost_model_buffered_bundles: VecDeque::with_capacity(transaction_capacity),
            tip_accounts,
            bundle_account_locker,
        }
    }

    pub fn unprocessed_bundles_len(&self) -> usize {
        self.unprocessed_bundles.len()
    }

    pub fn cost_model_buffered_bundles_len(&self) -> usize {
        self.cost_model_buffered_bundles.len()
    }

    pub fn num_packets_buffered(&self) -> usize {
        self.transaction_view_state_container.buffer_size()
    }

    /// Retries a bundle by inserting the transactions back into the transaction_view_state_container.
    /// The bundle is then pushed back to the cost_model_buffered_bundles queue.
    pub fn retry_bundle(&mut self, bundle: BundleStorageEntry) {
        for (container_id, transaction) in bundle.container_ids.iter().zip(bundle.transactions) {
            self.transaction_view_state_container
                .get_mut_transaction_state(*container_id)
                .unwrap()
                .retry_transaction(transaction);
        }
        self.cost_model_buffered_bundles
            .push_back(BundleTransactionId {
                container_ids: bundle.container_ids,
                message_hashes: bundle.message_hashes,
                hashes_tracked: bundle.hashes_tracked,
                reward_lamports: bundle.reward_lamports,
                sequence: bundle.sequence,
            });
    }

    /// Destroys a bundle by removing the transactions from the transaction_view_state_container.
    /// It's important that transactions in the BundleStorageEntry are not used after this call
    /// as it will lead to panic inside the TransactionViewStateContainer.
    pub fn destroy_bundle(&mut self, bundle: BundleStorageEntry) {
        remove_ids(
            &mut self.transaction_view_state_container,
            &bundle.container_ids,
        );
        if bundle.hashes_tracked
            && let Some(locker) = &self.bundle_account_locker
        {
            locker.untrack_pending_tx_hashes(&bundle.message_hashes);
        }
    }

    /// Pops the highest-reward bundle (FIFO on ties) from the unprocessed_bundles heap and
    /// returns it as a BundleStorageEntry. Returns None if there are no bundles to pop.
    /// Bundles survive a same-slot bank replacement; execution re-checks fork-dependent state.
    pub fn pop_bundle(&mut self, slot: Slot) -> Option<BundleStorageEntry> {
        if slot != self.last_slot {
            let mut retrack_hashes = Vec::new();
            while let Some(mut bundle) = self.cost_model_buffered_bundles.pop_front() {
                if !bundle.hashes_tracked && self.bundle_account_locker.is_some() {
                    retrack_hashes.extend_from_slice(&bundle.message_hashes);
                    bundle.hashes_tracked = true;
                }
                self.unprocessed_bundles.push(bundle);
            }
            if let Some(locker) = &self.bundle_account_locker
                && !retrack_hashes.is_empty()
            {
                locker.track_pending_tx_hashes(&retrack_hashes);
            }

            self.last_slot = slot;
        }

        // only want to pop from the unprocessed bundles heap and wait for slot boundary to refresh from cost_model_buffered_bundles
        let bundle = self.unprocessed_bundles.pop()?;
        let container_ids = bundle.container_ids;
        let (bundle_transactions, bundle_max_ages): (
            SmallVec<[RuntimeTransactionView; 5]>,
            SmallVec<[MaxAge; 5]>,
        ) = container_ids
            .iter()
            .map(|id| {
                self.transaction_view_state_container
                    .get_mut_transaction_state(*id)
                    .unwrap()
                    .take_transaction_for_scheduling()
            })
            .unzip();

        Some(BundleStorageEntry {
            container_ids,
            transactions: bundle_transactions,
            max_ages: bundle_max_ages,
            message_hashes: bundle.message_hashes,
            hashes_tracked: bundle.hashes_tracked,
            reward_lamports: bundle.reward_lamports,
            sequence: bundle.sequence,
        })
    }

    pub fn insert_bundle(
        &mut self,
        bundle: VerifiedPacketBundle,
        root_bank: &Bank,
        working_bank: &Bank,
        blacklisted_accounts: &HashSet<Pubkey>,
    ) -> Result<(), BundleStorageError> {
        let batch = bundle.take();

        // Packet checks
        if batch.is_empty() {
            return Err(BundleStorageError::EmptyBatch);
        }
        if batch.len() > Self::MAX_PACKETS_PER_BUNDLE {
            return Err(BundleStorageError::BundleTooLarge);
        }
        if let Some(idx) = batch
            .iter()
            .enumerate()
            .find_map(|(idx, packet)| packet.meta().discard().then_some(idx))
        {
            return Err(BundleStorageError::PacketMarkedDiscard(idx));
        }

        // Container checks
        if self
            .transaction_view_state_container
            .buffer_size()
            .saturating_add(batch.len())
            > self.transaction_capacity
        {
            return Err(BundleStorageError::ContainerFull);
        }

        let mut container_ids = SmallVec::<[usize; 5]>::new();
        let mut message_hashes = SmallVec::<[Hash; 5]>::new();
        let mut reward_lamports = 0u64;
        // Use the working bank's limits: a limit raised at an epoch boundary applies there before
        // the root bank reaches the new epoch. Execution re-checks locks against its own bank.
        let transaction_account_lock_limits = working_bank.get_transaction_account_lock_limits();

        for (idx, packet) in batch.iter().enumerate() {
            match TransactionViewReceiveAndBuffer::try_handle_packet(
                packet.buffer().clone(),
                root_bank,
                working_bank,
                transaction_account_lock_limits,
                blacklisted_accounts,
            ) {
                // The capacity check above leaves room for every packet in the bundle.
                Ok(state) => {
                    let tx = state.transaction();
                    let hash = *tx.message_hash();
                    if message_hashes.contains(&hash) {
                        remove_ids(&mut self.transaction_view_state_container, &container_ids);
                        return Err(BundleStorageError::DuplicateTransaction);
                    }
                    let priority_fee = tx
                        .transaction_configuration(&working_bank.feature_set)
                        .map_or(0, |cfg| cfg.priority_fee_lamports);
                    let explicit_tip = explicit_tip_lamports(tx, &self.tip_accounts);
                    reward_lamports = reward_lamports
                        .saturating_add(priority_fee)
                        .saturating_add(explicit_tip);
                    message_hashes.push(hash);
                    container_ids.push(
                        self.transaction_view_state_container
                            .insert_map_only(state)
                            .id,
                    );
                }
                Err(e) => {
                    // any error shall rollback any transactions added to the container
                    remove_ids(&mut self.transaction_view_state_container, &container_ids);
                    return Err(BundleStorageError::PacketFilterError((e, idx)));
                }
            }
        }

        let hashes_tracked = if let Some(locker) = &self.bundle_account_locker {
            locker.track_pending_tx_hashes(&message_hashes);
            true
        } else {
            false
        };
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.unprocessed_bundles.push(BundleTransactionId {
            container_ids,
            message_hashes,
            hashes_tracked,
            reward_lamports,
            sequence,
        });

        Ok(())
    }

    pub fn clear(&mut self) -> usize {
        let num_bundles = self.unprocessed_bundles.len() + self.cost_model_buffered_bundles.len();
        if num_bundles == 0 {
            return 0;
        }
        let mut cleared_hashes = Vec::new();
        for bundle in self
            .unprocessed_bundles
            .drain()
            .chain(self.cost_model_buffered_bundles.drain(..))
        {
            remove_ids(
                &mut self.transaction_view_state_container,
                &bundle.container_ids,
            );
            if bundle.hashes_tracked && self.bundle_account_locker.is_some() {
                cleared_hashes.extend_from_slice(&bundle.message_hashes);
            }
        }
        if let Some(locker) = &self.bundle_account_locker
            && !cleared_hashes.is_empty()
        {
            locker.untrack_pending_tx_hashes(&cleared_hashes);
        }
        num_bundles
    }
}

impl Drop for BundleStorage {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
pub(super) mod tests {
    use {
        crate::{
            banking_stage::transaction_scheduler::receive_and_buffer::PacketHandlingError,
            bundle_stage::{
                bundle_account_locker::BundleAccountLocker,
                bundle_storage::{
                    BundleStorage, BundleStorageError, SYSTEM_TRANSFER_LEN, SYSTEM_TRANSFER_TAG,
                    SYSTEM_TRANSFER_WITH_SEED_TAG,
                },
            },
            packet_bundle::VerifiedPacketBundle,
        },
        agave_feature_set::increase_tx_v1_account_lock_limit,
        ahash::{HashSet, HashSetExt},
        solana_account::AccountSharedData,
        solana_address_lookup_table_interface::{
            self as address_lookup_table,
            state::{AddressLookupTable, LookupTableMeta},
        },
        solana_genesis_config::GenesisConfig,
        solana_hash::Hash,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_leader_schedule::SlotLeader,
        solana_message::{AddressLoader, AddressLookupTableAccount, VersionedMessage, v0, v1},
        solana_perf::{
            packet::{BytesPacket, PacketBatch},
            test_tx::test_tx,
        },
        solana_pubkey::Pubkey,
        solana_runtime::bank::{Bank, NewBankOptions},
        solana_runtime_transaction::transaction_meta::TransactionMeta,
        solana_signer::Signer,
        solana_system_interface::instruction::{self as system_instruction, SystemInstruction},
        solana_transaction::{Transaction, versioned::VersionedTransaction},
        std::borrow::Cow,
    };

    pub(crate) fn insert_tx(
        bundle_storage: &mut BundleStorage,
        root_bank: &Bank,
        working_bank: &Bank,
        tx: &Transaction,
    ) {
        let packet = BytesPacket::from_data(tx).unwrap();
        bundle_storage
            .insert_bundle(
                VerifiedPacketBundle::new(PacketBatch::from(vec![packet])),
                root_bank,
                working_bank,
                &HashSet::new(),
            )
            .unwrap();
    }

    #[test_case::test_case(false, false, true; "root_inactive_keeps_locks")]
    #[test_case::test_case(false, true, true; "working_active_root_inactive_keeps_locks")]
    #[test_case::test_case(true, true, false; "root_active_drops_locks")]
    fn test_bundle_implicit_programdata_locks_follow_root_gate(
        root_active: bool,
        working_active: bool,
        expect_locks: bool,
    ) {
        use {
            crate::bundle_stage::bundle_account_locker::BundleAccountLocker,
            solana_runtime_transaction::{
                runtime_transaction::RuntimeTransaction, transaction_meta::TransactionMeta,
            },
            solana_transaction_error::TransactionError,
        };
        let feature_id = agave_feature_set::loaderv3_programdata_size_floor::id();
        let mut root_bank = Bank::new_for_tests(&GenesisConfig::default());
        if root_active {
            root_bank.activate_feature(&feature_id);
        } else {
            root_bank.deactivate_feature(&feature_id);
        }
        let (root_bank, _bank_forks) = root_bank.wrap_with_bank_forks_for_tests();
        let mut working_bank = Bank::new_from_parent(
            root_bank.clone(),
            SlotLeader::new_unique(),
            root_bank.slot() + 1,
        );
        if working_active {
            working_bank.activate_feature(&feature_id);
        } else {
            working_bank.deactivate_feature(&feature_id);
        }
        let program = Pubkey::new_unique();
        let programdata = Pubkey::find_program_address(
            &[program.as_ref()],
            &solana_sdk_ids::bpf_loader_upgradeable::id(),
        )
        .0;
        let tx = solana_system_transaction::transfer(&Keypair::new(), &program, 1, Hash::default());
        let mut storage = BundleStorage::with_capacity(10);
        storage
            .insert_bundle(
                VerifiedPacketBundle::new(PacketBatch::from(vec![
                    BytesPacket::from_data(tx).unwrap(),
                ])),
                &root_bank,
                &working_bank,
                &HashSet::new(),
            )
            .unwrap();
        let entry = storage.pop_bundle(working_bank.slot()).unwrap();
        assert_eq!(
            entry.transactions[0]
                .implicit_read_locks()
                .contains(&programdata),
            expect_locks
        );
        let locker = BundleAccountLocker::default();
        locker
            .lock_bundle(&entry.transactions[..], &working_bank)
            .unwrap();
        assert_eq!(
            locker
                .account_locks()
                .read_locks()
                .contains_key(&programdata),
            expect_locks
        );
        locker
            .unlock_bundle(&entry.transactions[..], &working_bank)
            .unwrap();
        assert!(locker.account_locks().read_locks().is_empty());
        assert!(locker.account_locks().write_locks().is_empty());

        let writer = RuntimeTransaction::from_transaction_for_tests(
            solana_system_transaction::transfer(&Keypair::new(), &programdata, 1, Hash::default()),
        );
        let writer_batch = working_bank.prepare_sanitized_batch(std::slice::from_ref(&writer));
        assert!(writer_batch.lock_results()[0].is_ok());
        let bundle_batch = working_bank.prepare_sanitized_batch(&entry.transactions[..]);
        assert_eq!(
            bundle_batch.lock_results()[0],
            if expect_locks {
                Err(TransactionError::AccountInUse)
            } else {
                Ok(())
            }
        );
        drop(bundle_batch);
        drop(writer_batch);
        storage.destroy_bundle(entry);
    }

    #[test]
    fn test_bundle_alt_resolution_uses_root_bank() {
        let (root_bank, _bank_forks) =
            Bank::new_with_bank_forks_for_tests(&GenesisConfig::default());
        let working_bank = Bank::new_from_parent(
            root_bank.clone(),
            SlotLeader::new_unique(),
            root_bank.slot() + 1,
        );
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let address_lookup_table_key = Pubkey::new_unique();
        let address_lookup_table = AddressLookupTable {
            meta: LookupTableMeta::default(),
            addresses: Cow::Borrowed(&[recipient]),
        };
        let data = address_lookup_table.serialize_for_tests().unwrap();
        let mut account =
            AccountSharedData::new(1, data.len(), &address_lookup_table::program::id());
        account.set_data_from_slice(&data);
        working_bank.store_account(&address_lookup_table_key, &account);

        let message = v0::Message::try_compile(
            &payer.pubkey(),
            &[system_instruction::transfer(&payer.pubkey(), &recipient, 1)],
            &[AddressLookupTableAccount {
                key: address_lookup_table_key,
                addresses: vec![recipient],
            }],
            working_bank.last_blockhash(),
        )
        .unwrap();

        assert!(
            AddressLoader::load_addresses(&working_bank, &message.address_table_lookups).is_ok()
        );

        let transaction =
            VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap();
        let packet = BytesPacket::from_data(transaction).unwrap();
        let bundle = VerifiedPacketBundle::new(PacketBatch::from(vec![packet]));
        let mut bundle_storage = BundleStorage::with_capacity(1);

        assert_eq!(
            bundle_storage.insert_bundle(
                bundle,
                root_bank.as_ref(),
                &working_bank,
                &HashSet::new(),
            ),
            Err(BundleStorageError::PacketFilterError((
                PacketHandlingError::ALTResolution,
                0,
            )))
        );
    }

    #[test]
    fn test_bundle_vote_only_check_uses_working_bank() {
        let (root_bank, _bank_forks) =
            Bank::new_with_bank_forks_for_tests(&GenesisConfig::default());
        let working_bank = Bank::new_from_parent_with_options(
            root_bank.clone(),
            SlotLeader::new_unique(),
            root_bank.slot() + 1,
            NewBankOptions {
                vote_only_bank: true,
            },
        );
        let packet = BytesPacket::from_data(test_tx()).unwrap();
        let bundle = VerifiedPacketBundle::new(PacketBatch::from(vec![packet]));
        let mut bundle_storage = BundleStorage::with_capacity(1);

        assert_eq!(
            bundle_storage.insert_bundle(
                bundle,
                root_bank.as_ref(),
                &working_bank,
                &HashSet::new(),
            ),
            Err(BundleStorageError::PacketFilterError((
                PacketHandlingError::Sanitization,
                0,
            )))
        );
    }

    #[test_case::test_case(true, 96, true; "raised_on_working_bank_only")]
    #[test_case::test_case(false, 65, false; "not_raised")]
    fn test_v1_lock_limit_follows_working_bank(
        working_raised: bool,
        num_accounts: usize,
        admitted: bool,
    ) {
        let set_v1_limit = |bank: &mut Bank, raised: bool| {
            if raised {
                bank.activate_feature(&increase_tx_v1_account_lock_limit::id());
            } else {
                bank.deactivate_feature(&increase_tx_v1_account_lock_limit::id());
            }
            let expected = if raised { 96 } else { 64 };
            assert_eq!(bank.get_transaction_account_lock_limits().v1, expected);
        };
        let mut root_bank = Bank::new_for_tests(&GenesisConfig::default());
        set_v1_limit(&mut root_bank, false);
        let (root_bank, _bank_forks) = root_bank.wrap_with_bank_forks_for_tests();
        let mut working_bank = Bank::new_from_parent(
            root_bank.clone(),
            SlotLeader::new_unique(),
            root_bank.slot() + 1,
        );
        set_v1_limit(&mut working_bank, working_raised);

        // The payer, the program and the instruction's accounts.
        let payer = Keypair::new();
        let accounts = (2..num_accounts)
            .map(|_| AccountMeta::new_readonly(Pubkey::new_unique(), false))
            .collect();
        let message = v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[Instruction::new_with_bytes(
                Pubkey::new_unique(),
                &[],
                accounts,
            )],
            Hash::new_unique(),
            v1::TransactionConfig {
                compute_unit_limit: Some(200_000),
                ..v1::TransactionConfig::empty()
            },
        )
        .unwrap();
        assert_eq!(message.account_keys.len(), num_accounts);
        let tx = VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap();
        let packet = BytesPacket::from_bytes(None, wincode::serialize(&tx).unwrap());

        let result = BundleStorage::with_capacity(1).insert_bundle(
            VerifiedPacketBundle::new(PacketBatch::from(vec![packet])),
            &root_bank,
            &working_bank,
            &HashSet::new(),
        );
        if admitted {
            assert_eq!(result, Ok(()));
        } else {
            assert_eq!(
                result,
                Err(BundleStorageError::PacketFilterError((
                    PacketHandlingError::LockValidation,
                    0,
                )))
            );
        }
    }

    #[test_case::test_case("empty", BundleStorageError::EmptyBatch)]
    #[test_case::test_case("too_large", BundleStorageError::BundleTooLarge)]
    #[test_case::test_case("discard", BundleStorageError::PacketMarkedDiscard(1))]
    #[test_case::test_case("duplicate", BundleStorageError::DuplicateTransaction)]
    #[test_case::test_case(
        "blacklisted",
        BundleStorageError::PacketFilterError((PacketHandlingError::FilterKey, 0))
    )]
    fn test_insert_bundle_rejected(case: &str, expected: BundleStorageError) {
        let mut bundle_storage = BundleStorage::with_capacity(10);
        let bank = Bank::new_for_tests(&GenesisConfig::default());
        let tx = test_tx();
        let packet = BytesPacket::from_data(&tx).unwrap();
        let packets = match case {
            "empty" => vec![],
            "too_large" => (0..BundleStorage::MAX_PACKETS_PER_BUNDLE + 1)
                .map(|_| BytesPacket::from_data(test_tx()).unwrap())
                .collect(),
            "discard" => {
                let mut discarded = BytesPacket::from_data(test_tx()).unwrap();
                discarded.meta_mut().set_discard(true);
                vec![packet, discarded]
            }
            "duplicate" => vec![packet.clone(), packet],
            _ => vec![packet],
        };
        let blacklisted_accounts = if case == "blacklisted" {
            HashSet::from_iter([tx.message().account_keys[0]])
        } else {
            HashSet::new()
        };
        let bundle = VerifiedPacketBundle::new(PacketBatch::from(packets));
        assert_eq!(
            bundle_storage.insert_bundle(bundle, &bank, &bank, &blacklisted_accounts),
            Err(expected)
        );
        assert!(bundle_storage.unprocessed_bundles.is_empty());
        assert!(bundle_storage.cost_model_buffered_bundles.is_empty());
        assert_eq!(bundle_storage.num_packets_buffered(), 0);
    }

    #[test]
    fn test_bundle_storage_exceeds_capacity() {
        let mut bundle_storage = BundleStorage::with_capacity(10);
        let bank = Bank::new_for_tests(&GenesisConfig::default());

        for i in 0..10 {
            insert_tx(&mut bundle_storage, &bank, &bank, &test_tx());
            assert_eq!(bundle_storage.unprocessed_bundles.len(), i + 1);
            assert_eq!(bundle_storage.num_packets_buffered(), i + 1);
        }

        let packet = BytesPacket::from_data(test_tx()).unwrap();

        let bundle = VerifiedPacketBundle::new(PacketBatch::from(vec![packet]));
        let result = bundle_storage.insert_bundle(bundle, &bank, &bank, &HashSet::new());
        assert_eq!(result, Err(BundleStorageError::ContainerFull));
        assert_eq!(bundle_storage.unprocessed_bundles.len(), 10);
        assert_eq!(bundle_storage.num_packets_buffered(), 10);
    }

    #[test]
    fn test_retry_bundle() {
        let mut bundle_storage = BundleStorage::with_capacity(10);

        let bank = Bank::new_for_tests(&GenesisConfig::default());
        let packet_1 = BytesPacket::from_data(test_tx()).unwrap();
        let packet_2 = BytesPacket::from_data(test_tx()).unwrap();
        let bundle = VerifiedPacketBundle::new(PacketBatch::from(vec![packet_1, packet_2]));
        let result = bundle_storage.insert_bundle(bundle, &bank, &bank, &HashSet::new());
        assert!(result.is_ok());

        let bundle_storage_entry = bundle_storage.pop_bundle(bank.slot()).unwrap();
        bundle_storage.retry_bundle(bundle_storage_entry);

        assert!(bundle_storage.pop_bundle(bank.slot()).is_none());
        assert!(bundle_storage.unprocessed_bundles.is_empty());
        assert_eq!(bundle_storage.cost_model_buffered_bundles.len(), 1);
        assert_eq!(bundle_storage.num_packets_buffered(), 2);

        let bundle = bundle_storage.pop_bundle(bank.slot() + 1).unwrap();
        bundle_storage.destroy_bundle(bundle);
        assert_eq!(bundle_storage.num_packets_buffered(), 0);
    }

    #[test]
    fn test_retry_bundle_ordering_preserved() {
        let mut bundle_storage = BundleStorage::with_capacity(100);
        let bank = Bank::new_for_tests(&GenesisConfig::default());

        let tx_1 = test_tx();
        let tx_2 = test_tx();
        let tx_3 = test_tx();
        let tx_4 = test_tx();

        for tx in [&tx_1, &tx_2, &tx_3, &tx_4] {
            insert_tx(&mut bundle_storage, &bank, &bank, tx);
        }

        let bundle_storage_entry_1 = bundle_storage.pop_bundle(bank.slot()).unwrap();
        assert_eq!(
            bundle_storage_entry_1.transactions[0].signatures()[0],
            tx_1.signatures[0]
        );
        let bundle_storage_entry_2 = bundle_storage.pop_bundle(bank.slot()).unwrap();
        assert_eq!(
            bundle_storage_entry_2.transactions[0].signatures()[0],
            tx_2.signatures[0]
        );

        bundle_storage.retry_bundle(bundle_storage_entry_1);
        bundle_storage.destroy_bundle(bundle_storage_entry_2);

        for tx in [&tx_1, &tx_3, &tx_4] {
            let bundle_storage_entry = bundle_storage.pop_bundle(bank.slot() + 1).unwrap();
            assert_eq!(
                bundle_storage_entry.transactions[0].signatures()[0],
                tx.signatures[0]
            );
        }
    }

    #[test]
    fn test_bundle_storage_tip_and_priority_fee_ordering_and_pending_hashes() {
        use solana_compute_budget_interface::ComputeBudgetInstruction;

        let tip_account = Pubkey::new_unique();
        let non_tip_account = Pubkey::new_unique();
        let locker = BundleAccountLocker::default();
        let watch = locker.release_watch();
        let bank = Bank::new_for_tests(&GenesisConfig::default());

        let make_transfer = |dest: &Pubkey, lamports: u64| {
            let payer = Keypair::new();
            Transaction::new_signed_with_payer(
                &[system_instruction::transfer(
                    &payer.pubkey(),
                    dest,
                    lamports,
                )],
                Some(&payer.pubkey()),
                &[&payer],
                bank.last_blockhash(),
            )
        };
        let make_pf_tx = |cu_limit: u32, cu_price_micro_lamports: u64| {
            let payer = Keypair::new();
            Transaction::new_signed_with_payer(
                &[
                    ComputeBudgetInstruction::set_compute_unit_limit(cu_limit),
                    ComputeBudgetInstruction::set_compute_unit_price(cu_price_micro_lamports),
                    system_instruction::transfer(&payer.pubkey(), &non_tip_account, 1),
                ],
                Some(&payer.pubkey()),
                &[&payer],
                bank.last_blockhash(),
            )
        };

        let low_tip = make_transfer(&tip_account, 1_000);
        let pf_only = make_pf_tx(100_000, 500_000); // 50_000 lamports priority fee
        let high_tip_first = make_transfer(&tip_account, 500_000);
        let high_tip_tie = make_transfer(&tip_account, 500_000);
        let non_tip_large = make_transfer(&non_tip_account, 5_000_000);

        let mut storage = BundleStorage::with_capacity_and_config(
            20,
            HashSet::from_iter([tip_account]),
            Some(locker.clone()),
        );

        for tx in [
            &low_tip,
            &pf_only,
            &high_tip_first,
            &high_tip_tie,
            &non_tip_large,
        ] {
            insert_tx(&mut storage, &bank, &bank, tx);
        }

        // All five tx message hashes are tracked immediately upon buffering.
        assert_eq!(locker.account_locks().pending_tx_hashes().len(), 5);
        assert_eq!(watch.generation(), 0);

        let expected = [
            high_tip_first.signatures[0],
            high_tip_tie.signatures[0],
            pf_only.signatures[0],
            low_tip.signatures[0],
        ];
        for sig in expected {
            let entry = storage.pop_bundle(bank.slot()).unwrap();
            assert_eq!(entry.transactions[0].signatures()[0], sig);
            let hash = *entry.transactions[0].message_hash();
            // Remains tracked while popped/in-flight, cleared on destroy.
            assert!(locker.account_locks().contains_pending_tx(&hash));
            let before = watch.generation();
            storage.destroy_bundle(entry);
            assert!(!locker.account_locks().contains_pending_tx(&hash));
            assert_eq!(watch.generation(), before + 1);
        }

        // Remaining bundle (non_tip_large) is untracked on clear/drop.
        assert_eq!(storage.unprocessed_bundles_len(), 1);
        assert_eq!(locker.account_locks().pending_tx_hashes().len(), 1);
        let before_drop = watch.generation();
        drop(storage);
        assert!(locker.account_locks().pending_tx_hashes().is_empty());
        assert_eq!(watch.generation(), before_drop + 1);
    }

    #[test]
    fn test_system_transfer_wire_tags_match_interface() {
        let transfer_bytes =
            bincode::serialize(&SystemInstruction::Transfer { lamports: 42 }).unwrap();
        assert_eq!(transfer_bytes.len(), SYSTEM_TRANSFER_LEN);
        assert_eq!(&transfer_bytes[..4], &SYSTEM_TRANSFER_TAG);
        assert_eq!(
            u64::from_le_bytes(transfer_bytes[4..12].try_into().unwrap()),
            42
        );
        let with_seed_bytes = bincode::serialize(&SystemInstruction::TransferWithSeed {
            lamports: 99,
            from_seed: "seed".to_string(),
            from_owner: Pubkey::default(),
        })
        .unwrap();
        assert!(with_seed_bytes.starts_with(&SYSTEM_TRANSFER_WITH_SEED_TAG));
    }

    #[test]
    fn test_explicit_tip_rejects_unsigned_or_self_transfer_and_retracks_mid_slot_retry() {
        let tip_account = Pubkey::new_unique();
        let locker = BundleAccountLocker::default();
        let bank = Bank::new_for_tests(&GenesisConfig::default());
        let mut storage = BundleStorage::with_capacity_and_config(
            20,
            HashSet::from_iter([tip_account]),
            Some(locker.clone()),
        );

        let payer = Keypair::new();
        let fake_from = Pubkey::new_unique();
        // Unsigned transfer claiming 10 SOL tip must score 0.
        let unsigned_tip = Transaction::new_signed_with_payer(
            &[Instruction::new_with_bytes(
                solana_sdk_ids::system_program::id(),
                &bincode::serialize(&SystemInstruction::Transfer {
                    lamports: 10_000_000_000,
                })
                .unwrap(),
                vec![
                    AccountMeta::new(fake_from, false),
                    AccountMeta::new(tip_account, false),
                ],
            )],
            Some(&payer.pubkey()),
            &[&payer],
            bank.last_blockhash(),
        );
        // Signed self-transfer to payer treated as tip_account would also score 0.
        let legit_small_tip = Transaction::new_signed_with_payer(
            &[system_instruction::transfer(
                &payer.pubkey(),
                &tip_account,
                5_000,
            )],
            Some(&payer.pubkey()),
            &[&payer],
            bank.last_blockhash(),
        );
        insert_tx(&mut storage, &bank, &bank, &unsigned_tip);
        insert_tx(&mut storage, &bank, &bank, &legit_small_tip);

        let first = storage.pop_bundle(bank.slot()).unwrap();
        assert_eq!(
            first.transactions[0].signatures()[0],
            legit_small_tip.signatures[0],
            "unsigned tip transfer must not outrank legitimate signed tip"
        );
        // Simulate mid-slot retryable deferral: untrack now, re-track automatically on next slot.
        let mut second = storage.pop_bundle(bank.slot()).unwrap();
        let second_hash = *second.transactions[0].message_hash();
        locker.untrack_pending_tx_hashes(second.tracked_hashes());
        second.mark_hashes_untracked();
        storage.retry_bundle(second);
        assert!(
            !locker.account_locks().contains_pending_tx(&second_hash),
            "mid-slot retried bundle should not keep hash tracked during remainder of slot"
        );
        storage.destroy_bundle(first);
        assert!(locker.account_locks().pending_tx_hashes().is_empty());

        // Next slot promotes cost_model_buffered_bundles and re-tracks pending hashes.
        let promoted = storage.pop_bundle(bank.slot() + 1).unwrap();
        assert_eq!(
            promoted.transactions[0].signatures()[0],
            unsigned_tip.signatures[0]
        );
        assert!(locker.account_locks().contains_pending_tx(&second_hash));
        storage.destroy_bundle(promoted);
        assert!(locker.account_locks().pending_tx_hashes().is_empty());
    }
}
