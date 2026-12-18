//! Advisory capacity probes for the bank that refused a direct Vault submission.
use {
    super::*, solana_cost_model::cost_model::CostModel,
    solana_runtime_transaction::transaction_with_meta::writable_accounts,
};

#[derive(Clone, Debug)]
pub struct CostRefundWatch {
    pub bank_id: u64,
    pub slot: Slot,
    generation: Arc<AtomicU64>,
    observed: u64,
    requested_cost: u64,
    allocated_data: u64,
    writable_accounts: Arc<[Pubkey]>,
}

impl PartialEq for CostRefundWatch {
    fn eq(&self, other: &Self) -> bool {
        self.bank_id == other.bank_id
            && self.slot == other.slot
            && self.observed == other.observed
            && Arc::ptr_eq(&self.generation, &other.generation)
            && self.requested_cost == other.requested_cost
            && self.allocated_data == other.allocated_data
            && self.writable_accounts == other.writable_accounts
    }
}
impl Eq for CostRefundWatch {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CostRefundStatus {
    Waiting,
    /// BAM owns scheduling. Restore the already-charged retry to its legacy timer.
    Disabled,
    /// A cost writer owns the tracker; retry the probe without acknowledging its refund.
    Busy,
    /// Same bank released capacity and this request currently fits. Nothing is reserved.
    Ready,
    /// A different open leader bank is available: use the existing timed fallback.
    NewBank,
}

impl CostRefundWatch {
    pub(super) fn new(
        bank: &Bank,
        tx: &RuntimeTransaction<SanitizedTransaction>,
        observed: u64,
    ) -> Self {
        let mut cost = CostModel::calculate_cost(tx, &bank.feature_set);
        // Keep the QoS fee-only fallback's minimum loaded-data reservation.
        cost.loaded_accounts_data_size_cost = cost
            .loaded_accounts_data_size_cost
            .max(CostModel::calculate_pages_cost(1));
        Self {
            bank_id: u64::from(bank.bank_id()),
            slot: bank.slot(),
            generation: bank.read_cost_tracker().unwrap().shared_refund_generation(),
            observed,
            requested_cost: cost.sum(),
            allocated_data: cost.allocated_accounts_data_size(),
            writable_accounts: writable_accounts(tx).copied().collect(),
        }
    }

    /// A watch for isolated tests of in-process consumers, without a validator context.
    #[doc(hidden)]
    pub fn for_tests(bank_id: u64, slot: Slot, generation: Arc<AtomicU64>) -> Self {
        Self {
            bank_id,
            slot,
            observed: generation.load(Ordering::Acquire),
            generation,
            requested_cost: 0,
            allocated_data: 0,
            writable_accounts: Arc::from([]),
        }
    }

    /// Cheap polling predicate. A marker sampled before admission avoids losing a refund
    /// between a refusal and installing the watch. The probe acknowledges it under the same
    /// tracker read lock as the capacity check, so a later refund remains observable.
    pub fn changed(&self) -> bool {
        self.generation.load(Ordering::Acquire) != self.observed
    }

    /// Snapshot before a probe, never after it: a refund racing a capacity read must remain
    /// visible. Also prevents blocked/closed banks monopolizing every bounded probe pass.
    pub fn observe_refunds(&mut self) {
        self.observed = self.generation.load(Ordering::Acquire);
    }

    fn probe(&mut self, bank: &Bank, tail_reached: bool, until_slot: Slot) -> CostRefundStatus {
        if bank.slot() > until_slot
            || tail_reached
            || bank.is_complete()
            || bank.is_frozen()
            || bank.vote_only_bank()
        {
            return CostRefundStatus::Waiting;
        }
        if u64::from(bank.bank_id()) != self.bank_id || bank.slot() != self.slot {
            return CostRefundStatus::NewBank;
        }
        let Ok(tracker) = bank.try_read_cost_tracker() else {
            return CostRefundStatus::Busy;
        };
        // Bank IDs can restart with a new bank lineage. The tracker-owned generation
        // pointer also fences an equal slot/ID from another bank or an Alpenglow reset.
        if !Arc::ptr_eq(&self.generation, &tracker.shared_refund_generation()) {
            return CostRefundStatus::NewBank;
        }
        self.observed = self.generation.load(Ordering::Acquire);
        let limits = tracker.get_limits();
        let fits = tracker.block_cost().saturating_add(self.requested_cost) <= limits.block_cost
            && self.requested_cost <= limits.account_cost
            && tracker
                .shared_allocated_accounts_data_size()
                .load()
                .saturating_add(self.allocated_data)
                <= limits.allocated_data_size
            && self.writable_accounts.iter().all(|account| {
                tracker
                    .account_cost(account)
                    .saturating_add(self.requested_cost)
                    <= limits.account_cost
            });
        if fits {
            CostRefundStatus::Ready
        } else {
            CostRefundStatus::Waiting
        }
    }
}

impl CostRefundWatch {
    /// Probe the exact currently open leader bank, respecting the submission's tail cutoff.
    /// This is advisory: normal QoS, account locks and recording checks run again on dispatch.
    pub fn poll(&mut self, threshold_bps: u16, until_slot: Slot) -> CostRefundStatus {
        let Some(context) = tx_api_context() else {
            return CostRefundStatus::Waiting;
        };
        self.poll_with_context(&context, threshold_bps, until_slot)
    }

    pub(super) fn poll_with_context(
        &mut self,
        context: &TxApiContext,
        threshold_bps: u16,
        until_slot: Slot,
    ) -> CostRefundStatus {
        if !context.cost_refund_wakes_enabled() {
            return CostRefundStatus::Disabled;
        }
        let watch = self;
        // Clone the bank and release PoH before taking any cost-tracker lock.
        let Some(bank) = context
            .poh_recorder
            .try_read()
            .ok()
            .and_then(|poh| leader_bank(&poh))
        else {
            return CostRefundStatus::Waiting;
        };
        if bank.leader_id() != &context.cluster_info.id() {
            return CostRefundStatus::Waiting;
        }
        watch.probe(
            &bank,
            submit_tail_reached(context, &bank, threshold_bps),
            until_slot,
        )
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_cost_model::{cost_tracker::CostTrackerLimits, transaction_cost::TransactionCost},
        solana_genesis_config::create_genesis_config,
    };

    fn cost(units: u64) -> TransactionCost {
        TransactionCost {
            signature_cost: 0,
            write_lock_cost: 0,
            data_bytes_cost: 0,
            programs_execution_cost: units,
            loaded_accounts_data_size_cost: 0,
            allocated_accounts_data_size: 0,
        }
    }
    fn setup() -> (Bank, CostRefundWatch, Pubkey) {
        let bank = Bank::new_for_tests(&create_genesis_config(1_000_000).0);
        let key = Pubkey::new_unique();
        let mut tracker = bank.write_cost_tracker().unwrap();
        tracker.set_limits(CostTrackerLimits::new(100, 100, 100));
        let generation = tracker.shared_refund_generation();
        tracker.try_add(&cost(95), [&key].into_iter()).unwrap();
        drop(tracker);
        let mut watch =
            CostRefundWatch::for_tests(u64::from(bank.bank_id()), bank.slot(), generation);
        watch.requested_cost = 10;
        watch.writable_accounts = Arc::from([key]);
        (bank, watch, key)
    }
    #[test]
    fn refund_wake_requires_enough_capacity_and_probe_never_reserves() {
        let (bank, mut watch, key) = setup();
        assert!(!watch.changed());
        assert_eq!(
            watch.probe(&bank, false, Slot::MAX),
            CostRefundStatus::Waiting
        );
        bank.write_cost_tracker()
            .unwrap()
            .update_cost(95, 92, [&key].into_iter());
        assert!(watch.changed());
        assert_eq!(
            watch.probe(&bank, false, Slot::MAX),
            CostRefundStatus::Waiting
        );
        assert!(!watch.changed());
        bank.write_cost_tracker()
            .unwrap()
            .update_cost(92, 90, [&key].into_iter());
        assert!(watch.changed());
        let before = bank.read_cost_tracker().unwrap().block_cost();
        assert_eq!(
            watch.probe(&bank, false, Slot::MAX),
            CostRefundStatus::Ready
        ); // exact limit
        let after = bank.read_cost_tracker().unwrap().block_cost();
        assert_eq!(before, after);
        assert_eq!(bank.read_cost_tracker().unwrap().account_cost(&key), 90);
    }
    #[test]
    fn unrelated_account_refund_cannot_release_the_account_cap() {
        let (bank, mut watch, key) = setup();
        let other = Pubkey::new_unique();
        {
            let mut tracker = bank.write_cost_tracker().unwrap();
            tracker.set_limits(CostTrackerLimits::new(100, 1000, 100));
            tracker.try_add(&cost(20), [&other].into_iter()).unwrap();
            tracker.remove(&cost(20), [&other].into_iter());
        }
        assert!(watch.changed());
        assert_eq!(
            watch.probe(&bank, false, Slot::MAX),
            CostRefundStatus::Waiting
        );
        bank.write_cost_tracker()
            .unwrap()
            .update_cost(95, 90, [&key].into_iter());
        assert_eq!(
            watch.probe(&bank, false, Slot::MAX),
            CostRefundStatus::Ready
        );
    }
    #[test]
    fn refund_watch_keeps_exact_bank_identity_and_respects_deadlines() {
        let (bank, mut watch, key) = setup();
        let other = Bank::new_for_tests(&create_genesis_config(1_000_000).0);
        assert_eq!(other.slot(), bank.slot());
        assert_eq!(
            watch.probe(&other, false, Slot::MAX),
            CostRefundStatus::NewBank
        );
        bank.write_cost_tracker()
            .unwrap()
            .remove(&cost(95), [&key].into_iter());
        assert!(watch.changed());
        assert_eq!(
            watch.probe(&bank, true, Slot::MAX),
            CostRefundStatus::Waiting
        );
        assert!(watch.changed()); // a tail check must not swallow the event
        bank.freeze();
        assert_eq!(
            watch.probe(&bank, false, Slot::MAX),
            CostRefundStatus::Waiting
        );
    }
    #[test]
    fn refund_probe_rejects_new_bank_past_policy_deadline_and_yields_to_cost_writer() {
        let (bank, mut watch, _) = setup();
        {
            let _writer = bank.write_cost_tracker().unwrap();
            assert_eq!(watch.probe(&bank, false, Slot::MAX), CostRefundStatus::Busy);
        }
        let leader = bank.leader().clone();
        let forks = BankForks::new_rw_arc(bank);
        let parent = forks.read().unwrap().root_bank();
        let child = Bank::new_from_parent(parent, leader, 1);
        assert_eq!(watch.probe(&child, false, 0), CostRefundStatus::Waiting);
        assert_eq!(watch.probe(&child, false, 1), CostRefundStatus::NewBank);
    }

    #[test]
    fn probe_honors_allocated_data_and_refund_before_watch_installation() {
        let (bank, mut watch, key) = setup();
        bank.write_cost_tracker()
            .unwrap()
            .remove(&cost(95), [&key].into_iter());
        assert!(watch.changed());
        watch.allocated_data = 101;
        assert_eq!(
            watch.probe(&bank, false, Slot::MAX),
            CostRefundStatus::Waiting
        );
        watch.allocated_data = 100;
        assert_eq!(
            watch.probe(&bank, false, Slot::MAX),
            CostRefundStatus::Ready
        );
    }
}
