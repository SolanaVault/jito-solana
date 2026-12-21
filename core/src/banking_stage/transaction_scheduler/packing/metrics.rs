//! Fee-weighted observations. Attempt counters are not unique transaction losses.
use {
    solana_clock::Slot,
    std::time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(crate) enum WakeReason {
    Lock,
    Worker,
    Refund,
    Bundle,
    BankLock,
    Deadline,
    Bank,
}

macro_rules! packing_counters {
    ($($field:ident),* $(,)?) => {
        #[derive(Default, Debug)]
        pub(super) struct PackingCounters { $(pub $field: u64,)* }
        impl PackingCounters {
            fn report(&self, name: &'static str, method: &'static str, slot: Slot, bank_id: u64) {
                let mut point = solana_metrics::create_datapoint!(@point name,
                    "method" => method,
                    ("slot", slot, i64), ("bank_id", bank_id, i64));
                $(point.add_field_i64(stringify!($field), self.$field.min(i64::MAX as u64) as i64);)*
                solana_metrics::submit(point, log::Level::Info);
            }
        }
    }
}

packing_counters! {
    passes, auction_waits, auction_bypasses, auction_bypass_enabled, nonce_dwell_deferrals, nonce_dwell_us, busy_coalesce_us, pacing_deferral_attempts, calibrated_cold_model_enabled, scanned, stale_ids, invalid_transactions, planning_budget_exhausted,
    planned, planned_reward_lamports, pair_replacements,
    admitted, admitted_reward_lamports, admitted_priority_fee_lamports,
    cancelled_before_dispatch, cancelled_priority_fee_lamports,
    committed, committed_failed, committed_reward_lamports, committed_priority_fee_lamports,
    committed_after_cost_deferral, priority_fees_after_cost_deferral,
    committed_after_time_deferral, priority_fees_after_time_deferral,
    cost_deferral_attempts, cost_deferred_priority_fee_lamports,
    account_cost_deferral_attempts, block_cost_deferral_attempts, data_cost_deferral_attempts,
    deadline_deferral_attempts, deadline_deferred_priority_fee_lamports,
    bytes_deferral_attempts, worker_deferral_attempts, conflict_deferral_attempts,
    priority_guard_deferral_attempts, bundle_conflict_deferral_attempts,
    bundle_hash_conflict_deferral_attempts,
    bank_lock_deferral_attempts,
    cost_wakeups, lock_wakeups, worker_wakeups, time_wakeups, bank_wakeups, bundle_rechecks,
    bank_lock_rechecks,
    worker_affinity_deferral_attempts, worker_credit_deferral_attempts,
    worker_horizon_deferral_attempts, worker_finish_deferral_attempts,
    worker_channel_deferral_attempts, worker_post_flush_credit_deferral_attempts,
    idle_paying_admissions, idle_paying_batches, idle_paying_staging_ns,
    shadow_cold_candidates, shadow_cold_admissions,
    final_slot_cold_arm, final_slot_cold_bam_interrupted, final_slot_cold_fit_attempts,
    final_slot_cold_fit_idle_attempts, final_slot_cold_fit_priority_fee_lamports,
    final_slot_cold_cancelled_before_dispatch, final_slot_cold_dispatched,
    final_slot_cold_committed, final_slot_cold_committed_priority_fee_lamports,
    final_slot_cold_uncommitted, final_slot_cold_returned_before_execution,
    final_slot_cold_recording_failures, final_slot_cold_started, final_slot_cold_estimated_us,
    final_slot_cold_service_us, final_slot_cold_service_underestimates,
    shadow_deadline_fit_attempts, shadow_deadline_fit_priority_fee_lamports,
    shadow_worker_fit_attempts, shadow_worker_fit_priority_fee_lamports,
    shadow_worker_fit_idle_paying_attempts,
    shadow_finish_samples, shadow_actual_finish_us,
    shadow_live_finish_error_us, shadow_finish_error_us,
    shadow_live_finish_underestimates, shadow_finish_underestimates,
    shadow_service_samples, shadow_actual_service_us,
    shadow_live_service_error_us, shadow_service_error_us,
    shadow_live_service_underestimates, shadow_service_underestimates,
    wake_calls, wake_ns, wake_completion_ns, wake_entries_visited, wake_stale_entries,
    wake_lock_entries_visited, wake_worker_entries_visited, wake_refund_entries_visited,
    wake_bundle_entries_visited, wake_bank_lock_entries_visited, wake_deadline_entries_visited,
    wake_lock_conflict_checks,
    wake_index_bucket_visits, wake_index_unique_matches, wake_index_stale_sweeps,
    wake_park_overflows, parked_evictions_purged,
    wake_lock_admissions, wake_worker_admissions, wake_refund_admissions,
    wake_bundle_admissions, wake_bank_lock_admissions, wake_deadline_admissions,
    wake_bank_admissions,
    wake_idle_paying_batches, wake_idle_paying_ns,
    uncommitted, uncommitted_priority_fee_lamports, expired_bank_returns,
    already_processed, recording_failures,
    already_processed_filter_enabled, already_processed_filter_checks,
    already_processed_filter_cache_busy, already_processed_filter_lookup_ns,
    already_processed_filter_hits, already_processed_filter_same_slot_hits,
    already_processed_filter_rooted_drops, already_processed_filter_unrooted_holds,
    already_processed_filter_nonce_fallbacks, already_processed_filter_hold_limit_fallbacks,
    already_processed_filter_skipped_priority_fee_lamports,
    expired_bank_priority_fee_lamports, recording_failure_priority_fee_lamports,
    requested_cost_units, predicted_cost_units, committed_cost_units,
    committed_requested_cost_units, committed_predicted_cost_units,
    learned_estimates, fallback_estimates, prediction_underestimates, prediction_error_units,
    execution_us, queue_us, record_us, prediction_time_error_us,
    service_us, max_service_us, max_queue_us, max_record_us,
    batches, batch_transactions, batch_bytes, batch_flush_full, batch_flush_time,
    batch_flush_bytes, batch_flush_pass, tail_admitted, tail_committed,
    scheduling_us, max_blocked, max_worker_queue_us, model_profiles,
    lookahead, auction_interval_us, queue_horizon_us, recording_margin_us, slot_duration_us,
    bank_block_cost, bank_block_limit, bank_account_limit, bank_entry_bytes, bank_entry_limit,
    blocked_at_report, inflight_at_report,
}

pub(super) struct PackingMetrics {
    pub counters: PackingCounters,
    method: &'static str,
    slot: Slot,
    bank_id: u64,
    last_report: Instant,
    initialized: bool,
}

impl Default for PackingMetrics {
    fn default() -> Self {
        Self::new(false)
    }
}

impl PackingMetrics {
    pub fn new(indexed_lock_wake: bool) -> Self {
        Self {
            counters: PackingCounters::default(),
            method: if indexed_lock_wake {
                "central-scheduler-packing-indexed"
            } else {
                "central-scheduler-packing"
            },
            slot: 0,
            bank_id: 0,
            last_report: Instant::now(),
            initialized: false,
        }
    }

    pub fn set_bank(&mut self, slot: Slot, bank_id: u64) {
        if !self.initialized || self.bank_id != bank_id {
            self.report("banking_stage_packing_slot_metrics");
            self.counters = PackingCounters::default();
            self.slot = slot;
            self.bank_id = bank_id;
            self.initialized = true;
        }
    }

    /// Cumulative diagnostic snapshots. Aggregate the separate final slot measurement.
    pub fn maybe_report(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_report) >= Duration::from_secs(1) {
            self.report("banking_stage_packing_metrics");
            self.last_report = now;
        }
    }

    pub fn finish(&mut self) {
        self.report("banking_stage_packing_slot_metrics");
        self.counters = PackingCounters::default();
        self.initialized = false;
    }

    pub fn report(&self, name: &'static str) {
        let c = &self.counters;
        if c.final_slot_cold_arm != 0 && name == "banking_stage_packing_slot_metrics" {
            log::info!(
                "PACKING_FINAL_SLOT_COLD slot={} bank_id={} arm={} bam_interrupted={} \
                 fit_attempts={} fit_idle_attempts={} fit_fee_lamports={} \
                 cancelled_before_dispatch={} dispatched={} committed={} \
                 committed_priority_fee_lamports={} uncommitted={} returned_before_execution={} \
                 recording_failures={} started={} estimated_us={} service_us={} \
                 service_underestimates={} bank_packing_committed={} \
                 bank_packing_priority_fee_lamports={} bank_packing_recording_failures={}",
                self.slot,
                self.bank_id,
                c.final_slot_cold_arm,
                c.final_slot_cold_bam_interrupted,
                c.final_slot_cold_fit_attempts,
                c.final_slot_cold_fit_idle_attempts,
                c.final_slot_cold_fit_priority_fee_lamports,
                c.final_slot_cold_cancelled_before_dispatch,
                c.final_slot_cold_dispatched,
                c.final_slot_cold_committed,
                c.final_slot_cold_committed_priority_fee_lamports,
                c.final_slot_cold_uncommitted,
                c.final_slot_cold_returned_before_execution,
                c.final_slot_cold_recording_failures,
                c.final_slot_cold_started,
                c.final_slot_cold_estimated_us,
                c.final_slot_cold_service_us,
                c.final_slot_cold_service_underestimates,
                c.committed,
                c.committed_priority_fee_lamports,
                c.recording_failures,
            );
        }
        if c.passes != 0 || c.committed != 0 {
            self.counters
                .report(name, self.method, self.slot, self.bank_id);
        }
    }
}

impl Drop for PackingMetrics {
    fn drop(&mut self) {
        self.report("banking_stage_packing_slot_metrics");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshots_are_cumulative_and_bank_transition_resets() {
        let mut metrics = PackingMetrics::default();
        metrics.set_bank(4, 100);
        metrics.counters.committed = 2;
        metrics.counters.committed_priority_fee_lamports = 500;
        metrics.maybe_report(Instant::now() + Duration::from_secs(2));
        assert_eq!(metrics.counters.committed, 2);
        metrics.set_bank(4, 100);
        assert_eq!(metrics.counters.committed_priority_fee_lamports, 500);
        metrics.set_bank(4, 101);
        assert_eq!(metrics.counters.committed, 0);
        assert_eq!(metrics.counters.committed_priority_fee_lamports, 0);
    }

    #[test]
    fn bank_zero_is_valid_and_finish_does_not_report_twice_on_drop() {
        let mut metrics = PackingMetrics::default();
        metrics.set_bank(0, 0);
        metrics.counters.committed = 1;
        metrics.set_bank(0, 0);
        assert_eq!(metrics.counters.committed, 1);
        metrics.finish();
        assert!(!metrics.initialized);
        assert_eq!(metrics.counters.committed, 0);
        metrics.finish();
        metrics.set_bank(1, 1);
        assert_eq!(metrics.counters.committed, 0);
    }
}
