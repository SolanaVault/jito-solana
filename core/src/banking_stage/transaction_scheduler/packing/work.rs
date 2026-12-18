//! A queued reservation owns its refund until the Consumer starts execution.
use {
    super::{cold_trial::ColdTrialBank, compat::can_schedule},
    crate::banking_stage::consumer::ProcessTransactionBatchOutput,
    solana_cost_model::transaction_cost::TransactionCost,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    std::{sync::Arc, time::Instant},
};

pub struct PackingWork {
    bank: Arc<Bank>,
    reservations: Vec<(TransactionCost, Vec<Pubkey>)>,
    pub dispatched_at: Instant,
    pub queue_us: u64,
    pub execution_us: u64,
    pub record_us: u64,
    pub service_us: u64,
    pub started: bool,
    started_at: Option<Instant>,
    cold_trial: Option<(Arc<ColdTrialBank>, u64)>,
}

impl PackingWork {
    pub(super) fn bank_id(&self) -> solana_clock::BankId {
        u64::from(self.bank.bank_id())
    }

    pub(crate) fn new(bank: Arc<Bank>, now: Instant) -> Self {
        Self {
            bank,
            reservations: Vec::new(),
            dispatched_at: now,
            queue_us: 0,
            execution_us: 0,
            record_us: 0,
            service_us: 0,
            started: false,
            started_at: None,
            cold_trial: None,
        }
    }

    /// The worker rechecks the latest safe start after any channel or OS delay.
    pub(crate) fn set_cold_trial(&mut self, bank: Arc<ColdTrialBank>, service_us: u64) {
        self.cold_trial = Some((bank, service_us));
    }

    pub(crate) fn cold_trial_expired(&self) -> bool {
        self.cold_trial.as_ref().is_some_and(|(trial, service_us)| {
            !can_schedule(&self.bank) || !trial.can_start(Instant::now(), *service_us)
        })
    }

    /// `cost` must already be reserved, including the in-flight transaction count.
    pub(crate) fn push(&mut self, cost: TransactionCost, accounts: Vec<Pubkey>) {
        self.reservations.push((cost, accounts));
    }

    pub(crate) fn start_execution(&mut self) {
        self.finish_queue_wait();
        self.started = true;
        self.started_at = Some(Instant::now());
        // Consumer now settles the costs on all normal return paths.
        self.reservations.clear();
    }

    pub(crate) fn finish_queue_wait(&mut self) {
        if self.started {
            return;
        }
        self.queue_us = self
            .dispatched_at
            .elapsed()
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
    }

    pub(crate) fn finish_execution(&mut self, output: &ProcessTransactionBatchOutput) {
        let (execution_us, record_us) = super::compat::worker_timings(output);
        self.execution_us = execution_us;
        self.record_us = record_us;
        self.service_us = self
            .started_at
            .map(|start| start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0);
    }
}

impl Drop for PackingWork {
    fn drop(&mut self) {
        if self.reservations.is_empty() {
            return;
        }
        let mut tracker = self.bank.write_cost_tracker().unwrap();
        for (cost, accounts) in &self.reservations {
            tracker.remove(cost, accounts.iter());
        }
        tracker.sub_transactions_in_flight(self.reservations.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_work_releases_cost_and_inflight_count_on_drop() {
        let bank = Arc::new(Bank::default_for_tests());
        let key = Pubkey::new_unique();
        let cost = TransactionCost {
            signature_cost: 100,
            write_lock_cost: 0,
            data_bytes_cost: 0,
            programs_execution_cost: 1000,
            loaded_accounts_data_size_cost: 0,
            allocated_accounts_data_size: 24,
        };
        let generation = bank.read_cost_tracker().unwrap().shared_refund_generation();
        {
            let mut tracker = bank.write_cost_tracker().unwrap();
            tracker.try_add(&cost, std::iter::once(&key)).unwrap();
            tracker.add_transactions_in_flight(1);
        }
        let mut work = PackingWork::new(bank.clone(), Instant::now());
        work.push(cost, vec![key]);
        drop(work);
        let tracker = bank.read_cost_tracker().unwrap();
        assert_eq!(tracker.block_cost(), 0);
        assert_eq!(tracker.account_cost(&key), 0);
        assert_eq!(tracker.in_flight_transaction_count(), 0);
        assert_eq!(generation.load(std::sync::atomic::Ordering::Acquire), 1);
    }

    #[test]
    fn consumer_owns_settlement_after_execution_starts() {
        let bank = Arc::new(Bank::default_for_tests());
        let cost = TransactionCost {
            signature_cost: 100,
            write_lock_cost: 0,
            data_bytes_cost: 0,
            programs_execution_cost: 0,
            loaded_accounts_data_size_cost: 0,
            allocated_accounts_data_size: 0,
        };
        bank.write_cost_tracker()
            .unwrap()
            .try_add(&cost, std::iter::empty())
            .unwrap();
        bank.write_cost_tracker()
            .unwrap()
            .add_transactions_in_flight(1);
        let mut work = PackingWork::new(bank.clone(), Instant::now());
        work.push(cost, vec![]);
        work.start_execution();
        drop(work);
        assert_eq!(bank.read_cost_tracker().unwrap().block_cost(), 100);
        assert_eq!(
            bank.read_cost_tracker()
                .unwrap()
                .in_flight_transaction_count(),
            1
        );
    }
}
