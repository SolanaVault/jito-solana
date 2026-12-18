//! Bounded, short-lived hints. These estimates never replace runtime cost limits.
use {
    ahash::{AHashMap, RandomState},
    solana_clock::Slot,
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    std::{
        collections::VecDeque,
        hash::{BuildHasher, Hash, Hasher},
    },
};

const MIN_SAMPLES: u32 = 4;
const MAX_AGE_SLOTS: Slot = 64;
const MIN_COLD_TIME_SAMPLES: u32 = 8;
const CALIBRATED_COLD_MAX_AGE_SLOTS: Slot = 200_000;
const CALIBRATED_FALLBACK_COST_PER_US: u64 = 300;
const CALIBRATED_FALLBACK_OVERHEAD_US: u64 = 250;
const SECOND_CHANCE_EVICTION_SCAN: usize = 8;

#[derive(Clone, Copy, Debug)]
pub(super) struct Estimate {
    pub cost: u64,
    pub execution_us: u64,
    pub learned: bool,
}

#[derive(Clone, Copy)]
struct Observation {
    cost: u64,
    execution_us: u64,
    peak_us: u64,
    samples: u32,
    slot: Slot,
}

#[derive(Clone, Copy, Default)]
struct ColdTimeObservation {
    service_us: u64,
    peak_us: u64,
    samples: u32,
    slot: Slot,
}

impl ColdTimeObservation {
    fn is_fresh(&self, slot: Slot, max_age: Slot) -> bool {
        slot.checked_sub(self.slot)
            .is_some_and(|age| age <= max_age)
    }
}

pub(super) struct ExecutionModel {
    hashes: RandomState,
    observations: AHashMap<u64, Observation>,
    insertion_order: VecDeque<u64>,
    capacity: usize,
    cold_time: [ColdTimeObservation; u64::BITS as usize],
    calibrated: bool,
}

impl ExecutionModel {
    pub fn new(capacity: usize) -> Self {
        Self {
            hashes: RandomState::new(),
            observations: AHashMap::new(),
            insertion_order: VecDeque::new(),
            capacity: capacity.max(1),
            cold_time: [ColdTimeObservation::default(); u64::BITS as usize],
            calibrated: false,
        }
    }

    pub fn set_calibrated(&mut self, enabled: bool) {
        self.calibrated = enabled;
    }

    fn cold_max_age_slots(&self) -> Slot {
        Self::max_age_slots(self.calibrated)
    }

    fn max_age_slots(calibrated: bool) -> Slot {
        if calibrated {
            CALIBRATED_COLD_MAX_AGE_SLOTS
        } else {
            MAX_AGE_SLOTS
        }
    }

    pub fn clear(&mut self) {
        self.clear_profiles();
        self.cold_time.fill(ColdTimeObservation::default());
    }

    /// Clear per-shape profiles while keeping pooled cold requested-cost timing
    /// buckets warm across leader windows and single-program upgrades.
    pub fn clear_profiles(&mut self) {
        self.observations.clear();
        self.insertion_order.clear();
    }

    pub fn key(&self, tx: &impl TransactionWithMeta) -> u64 {
        let mut hash = self.hashes.build_hasher();
        tx.num_write_locks().hash(&mut hash);
        tx.signature_details()
            .num_transaction_signatures()
            .hash(&mut hash);
        for (program, instruction) in tx.program_instructions_iter() {
            program.hash(&mut hash);
            instruction.data.len().hash(&mut hash);
            // Include instruction discriminants, but allow amounts and limits to vary.
            if program == &solana_sdk_ids::compute_budget::id() {
                instruction.data.first().hash(&mut hash);
            } else if program == &solana_system_interface::program::id() {
                // SystemInstruction uses a four-byte enum discriminant.
                instruction
                    .data
                    .get(..instruction.data.len().min(4))
                    .hash(&mut hash);
            } else {
                instruction
                    .data
                    .get(..instruction.data.len().min(8))
                    .hash(&mut hash);
            }
        }
        hash.finish()
    }

    #[cfg(test)]
    pub fn estimate(&self, key: u64, requested_cost: u64, slot: Slot) -> Estimate {
        self.estimate_with_mode(key, requested_cost, slot, self.calibrated)
    }

    pub fn estimate_with_mode(
        &self,
        key: u64,
        requested_cost: u64,
        slot: Slot,
        calibrated: bool,
    ) -> Estimate {
        let fallback_execution_us = if calibrated {
            self.calibrated_cold_execution_us(requested_cost, slot)
                .unwrap_or_else(|| {
                    (requested_cost.saturating_add(CALIBRATED_FALLBACK_COST_PER_US - 1)
                        / CALIBRATED_FALLBACK_COST_PER_US)
                        .saturating_add(CALIBRATED_FALLBACK_OVERHEAD_US)
                })
        } else {
            requested_cost.saturating_add(29) / 30 + 100
        };
        let fallback = Estimate {
            cost: requested_cost.max(1),
            execution_us: fallback_execution_us,
            learned: false,
        };
        let Some(observation) = self.observations.get(&key) else {
            return fallback;
        };
        if observation.samples < MIN_SAMPLES
            || slot < observation.slot
            || slot - observation.slot > Self::max_age_slots(calibrated)
        {
            return fallback;
        }
        Estimate {
            cost: observation
                .cost
                .saturating_add(observation.cost / 4)
                .max(1)
                .min(requested_cost.max(1)),
            execution_us: observation
                .execution_us
                .saturating_add(observation.execution_us / 4)
                .max(observation.peak_us)
                .saturating_add(50),
            learned: true,
        }
    }

    pub fn observe(&mut self, key: u64, cost: u64, execution_us: u64, slot: Slot) {
        let max_age = Self::max_age_slots(self.calibrated);
        if let Some(previous) = self.observations.get_mut(&key) {
            if slot < previous.slot || slot - previous.slot > max_age {
                *previous = Observation {
                    cost,
                    execution_us,
                    peak_us: execution_us,
                    samples: 1,
                    slot,
                };
            } else {
                // A weighted mean without overflowing on maliciously large inputs.
                previous.cost = weighted_mean(previous.cost, cost);
                previous.execution_us = weighted_mean(previous.execution_us, execution_us);
                previous.peak_us = if self.calibrated {
                    decay_peak(previous.peak_us, execution_us)
                } else {
                    previous.peak_us.max(execution_us)
                };
                previous.samples = previous.samples.saturating_add(1);
                previous.slot = slot;
            }
            return;
        }
        if self.observations.len() == self.capacity {
            let mut evicted = false;
            if self.calibrated {
                let scan = self.insertion_order.len().min(SECOND_CHANCE_EVICTION_SCAN);
                for _ in 0..scan {
                    let Some(candidate) = self.insertion_order.pop_front() else {
                        break;
                    };
                    let stale_or_unlearned = self.observations.get(&candidate).is_none_or(|obs| {
                        obs.samples < MIN_SAMPLES || slot < obs.slot || slot - obs.slot > max_age
                    });
                    if stale_or_unlearned {
                        self.observations.remove(&candidate);
                        evicted = true;
                        break;
                    }
                    self.insertion_order.push_back(candidate);
                }
            }
            if !evicted && let Some(oldest) = self.insertion_order.pop_front() {
                self.observations.remove(&oldest);
            }
        }
        self.insertion_order.push_back(key);
        self.observations.insert(
            key,
            Observation {
                cost,
                execution_us,
                peak_us: execution_us,
                samples: 1,
                slot,
            },
        );
    }

    fn calibrated_cold_execution_us(&self, requested_cost: u64, slot: Slot) -> Option<u64> {
        let observation = &self.cold_time[requested_cost.max(1).ilog2() as usize];
        if observation.samples < MIN_COLD_TIME_SAMPLES
            || !observation.is_fresh(slot, CALIBRATED_COLD_MAX_AGE_SLOTS)
        {
            return None;
        }
        Some(
            observation
                .service_us
                .saturating_add(observation.service_us / 2)
                .max(observation.peak_us)
                .saturating_add(150),
        )
    }

    /// Shadow estimate for a fallback transaction. Requested-cost buckets pool samples
    /// across cold profiles without allocating or changing the production estimate.
    pub fn shadow_cold_execution_us(&self, requested_cost: u64, slot: Slot) -> Option<u64> {
        let observation = &self.cold_time[requested_cost.max(1).ilog2() as usize];
        if observation.samples < MIN_COLD_TIME_SAMPLES
            || !observation.is_fresh(slot, self.cold_max_age_slots())
        {
            return None;
        }
        Some(
            observation
                .service_us
                .saturating_add(observation.service_us / 4)
                .max(observation.peak_us)
                .saturating_add(100),
        )
    }

    /// Accept a fallback commit's cost-weighted share of measured batch service time.
    pub fn observe_cold_time(&mut self, requested_cost: u64, service_us: u64, slot: Slot) {
        if service_us == 0 {
            return;
        }
        let max_age = self.cold_max_age_slots();
        let calibrated = self.calibrated;
        let observation = &mut self.cold_time[requested_cost.max(1).ilog2() as usize];
        if observation.samples == 0 || !observation.is_fresh(slot, max_age) {
            *observation = ColdTimeObservation {
                service_us,
                peak_us: service_us,
                samples: 1,
                slot,
            };
            return;
        }
        observation.service_us = weighted_mean(observation.service_us, service_us);
        observation.peak_us = if calibrated {
            decay_peak(observation.peak_us, service_us)
        } else {
            observation.peak_us.max(service_us)
        };
        observation.samples = observation.samples.saturating_add(1);
        observation.slot = slot;
    }

    pub fn len(&self) -> usize {
        self.observations.len()
    }
}

fn weighted_mean(previous: u64, sample: u64) -> u64 {
    ((u128::from(previous) * 3 + u128::from(sample)) / 4) as u64
}

fn decay_peak(previous: u64, sample: u64) -> u64 {
    if sample >= previous {
        sample
    } else {
        ((u128::from(previous) * 15 + u128::from(sample)) / 16) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learns_after_warmup_and_retains_authoritative_cost_bound() {
        let mut model = ExecutionModel::new(8);
        assert!(!model.estimate(1, 1000, 2).learned);
        for _ in 0..3 {
            model.observe(1, 200, 30, 2);
        }
        assert!(!model.estimate(1, 1000, 2).learned);
        model.observe(1, 200, 30, 2);
        let estimate = model.estimate(1, 1000, 2);
        assert_eq!(estimate.cost, 250);
        assert_eq!(estimate.execution_us, 87);
        assert!(estimate.learned);
        assert_eq!(model.estimate(1, 100, 2).cost, 100);
        assert_eq!(model.estimate(1, 0, 2).cost, 1);
    }

    #[test]
    fn expires_and_restarts_on_slot_regression() {
        let mut model = ExecutionModel::new(8);
        for _ in 0..4 {
            model.observe(1, 200, 30, 2);
        }
        assert!(!model.estimate(1, 1000, 1).learned);
        assert!(!model.estimate(1, 1000, 67).learned);
        model.observe(1, 800, 90, 67);
        assert!(!model.estimate(1, 1000, 67).learned);
        model.clear();
        assert_eq!(model.len(), 0);
    }

    #[test]
    fn bounded_cache_and_saturating_extreme_samples() {
        let mut model = ExecutionModel::new(2);
        for key in 0..3 {
            for _ in 0..4 {
                model.observe(key, u64::MAX, u64::MAX, 2);
            }
        }
        assert_eq!(model.len(), 2);
        assert!(!model.estimate(0, 1000, 2).learned);
        assert_eq!(model.estimate(2, 1000, 2).cost, 1000);
        assert_eq!(model.estimate(2, 1000, 2).execution_us, u64::MAX);
    }

    #[test]
    fn a_slow_sample_immediately_raises_time_estimate() {
        let mut model = ExecutionModel::new(2);
        for _ in 0..4 {
            model.observe(1, 100, 10, 2);
        }
        model.observe(1, 100, 1000, 2);
        assert!(model.estimate(1, 200, 2).execution_us >= 1000);
    }

    #[test]
    fn shadow_cold_time_requires_positive_samples_in_the_same_bucket() {
        let mut model = ExecutionModel::new(8);
        let stock = model.estimate(1, 1024, 5);
        for _ in 0..MIN_COLD_TIME_SAMPLES - 1 {
            model.observe_cold_time(1024, 200, 5);
        }
        model.observe_cold_time(1024, 0, 5);
        model.observe_cold_time(2048, 10, 5);
        assert_eq!(model.shadow_cold_execution_us(1024, 5), None);

        model.observe_cold_time(1536, 200, 5);
        assert_eq!(model.shadow_cold_execution_us(2047, 5), Some(350));
        assert_eq!(model.shadow_cold_execution_us(2048, 5), None);
        let after = model.estimate(1, 1024, 5);
        assert_eq!(after.cost, stock.cost);
        assert_eq!(after.execution_us, stock.execution_us);
        assert!(!after.learned);
    }

    #[test]
    fn shadow_cold_time_expires_and_resets_with_the_production_model() {
        let mut model = ExecutionModel::new(8);
        for _ in 0..MIN_COLD_TIME_SAMPLES {
            model.observe_cold_time(1024, 1000, 5);
        }
        assert_eq!(model.shadow_cold_execution_us(1024, 4), None);
        assert_eq!(model.shadow_cold_execution_us(1024, 69), Some(1350));
        assert_eq!(model.shadow_cold_execution_us(1024, 70), None);

        for _ in 0..MIN_COLD_TIME_SAMPLES {
            model.observe_cold_time(1024, 80, 70);
        }
        assert_eq!(model.shadow_cold_execution_us(1024, 70), Some(200));
        model.observe_cold_time(1024, 80, 69);
        assert_eq!(model.shadow_cold_execution_us(1024, 69), None);

        for _ in 0..MIN_COLD_TIME_SAMPLES {
            model.observe_cold_time(1024, 80, 69);
        }
        model.clear();
        assert_eq!(model.shadow_cold_execution_us(1024, 69), None);
    }

    #[test]
    fn shadow_cold_time_immediately_accounts_for_slow_samples() {
        let mut model = ExecutionModel::new(8);
        for _ in 0..MIN_COLD_TIME_SAMPLES {
            model.observe_cold_time(u64::MAX, 80, 5);
        }
        model.observe_cold_time(u64::MAX, 1_000, 5);
        assert_eq!(model.shadow_cold_execution_us(u64::MAX, 5), Some(1_100));
        model.observe_cold_time(u64::MAX, u64::MAX, 5);
        assert_eq!(model.shadow_cold_execution_us(u64::MAX, 5), Some(u64::MAX));
    }

    #[test]
    fn shape_ignores_prices_limits_and_transfer_amounts_but_distinguishes_instructions() {
        use {
            solana_compute_budget_interface::ComputeBudgetInstruction,
            solana_hash::Hash,
            solana_keypair::Keypair,
            solana_message::Message,
            solana_pubkey::Pubkey,
            solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
            solana_signer::Signer,
            solana_system_interface::instruction::{assign, transfer},
            solana_transaction::Transaction,
        };
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let make = |amount, limit, price, assignment| {
            let ix = if assignment {
                assign(&payer.pubkey(), &recipient)
            } else {
                transfer(&payer.pubkey(), &recipient, amount)
            };
            RuntimeTransaction::from_transaction_for_tests(Transaction::new(
                &[&payer],
                Message::new(
                    &[
                        ix,
                        ComputeBudgetInstruction::set_compute_unit_limit(limit),
                        ComputeBudgetInstruction::set_compute_unit_price(price),
                    ],
                    Some(&payer.pubkey()),
                ),
                Hash::default(),
            ))
        };
        let model = ExecutionModel::new(8);
        let key = model.key(&make(1, 1000, 1, false));
        assert_eq!(key, model.key(&make(10_000, 200_000, 999_999, false)));
        assert_ne!(key, model.key(&make(1, 1000, 1, true)));
    }

    #[test]
    fn calibrated_cold_prior_persists_across_profiles_and_decays_peaks() {
        let mut model = ExecutionModel::new(8);
        model.set_calibrated(true);

        // Cold prior keeps 1.4M CU under the 5 ms worker queue horizon while preserving cost.
        let est_200k = model.estimate(1, 200_000, 100);
        assert_eq!(est_200k.cost, 200_000);
        assert_eq!(est_200k.execution_us, 917);
        assert!(!est_200k.learned);

        let est_1400k = model.estimate(1, 1_400_000, 100);
        assert_eq!(est_1400k.cost, 1_400_000);
        assert_eq!(est_1400k.execution_us, 4_917);
        assert!(est_1400k.execution_us < 5_000);
        assert!(!est_1400k.learned);

        // Extreme inputs do not overflow.
        let _ = model.estimate(1, u64::MAX, 100);
        assert_eq!(decay_peak(u64::MAX, u64::MAX), u64::MAX);

        // Baseline mode can be requested dynamically (e.g., on BAM takeover).
        assert_eq!(
            model.estimate_with_mode(1, 1_400_000, 100, false).execution_us,
            1_400_000u64.div_ceil(30) + 100
        );

        // Warm both a profile and a cold bucket; clear_profiles preserves cold_time across long gaps.
        for _ in 0..MIN_SAMPLES {
            model.observe(7, 50_000, 200, 100);
        }
        for _ in 0..MIN_COLD_TIME_SAMPLES {
            model.observe_cold_time(200_000, 200, 100);
        }
        model.clear_profiles();
        assert_eq!(model.len(), 0);
        let warm = model.estimate(7, 200_000, 44_412);
        assert!(!warm.learned);
        assert_eq!(warm.cost, 200_000);
        assert_eq!(warm.execution_us, 450); // (200 + 100).max(200) + 150
        assert_eq!(model.shadow_cold_execution_us(200_000, 200_100), Some(350));
        // Expires past CALIBRATED_COLD_MAX_AGE_SLOTS and on slot regression.
        assert_eq!(model.shadow_cold_execution_us(200_000, 200_101), None);
        assert_eq!(model.estimate(7, 200_000, 200_101).execution_us, 917);
        assert_eq!(model.shadow_cold_execution_us(200_000, 99), None);
        assert_eq!(model.estimate(7, 200_000, 99).execution_us, 917);

        // Single outlier spikes immediately, then decays back down across normal samples.
        model.observe_cold_time(200_000, 7_330, 101);
        let spiked = model.estimate(7, 200_000, 101).execution_us;
        assert!(spiked >= 7_330);
        for _ in 0..48 {
            model.observe_cold_time(200_000, 200, 102);
        }
        let recovered = model.estimate(7, 200_000, 102).execution_us;
        assert!(recovered < 1_000, "expected decay below 1000 us, got {recovered}");

        // Per-profile peak also spikes immediately and decays on calibrated mode.
        for _ in 0..MIN_SAMPLES {
            model.observe(9, 50_000, 150, 200);
        }
        model.observe(9, 50_000, 5_000, 200);
        assert!(model.estimate(9, 50_000, 200).execution_us >= 5_000);
        for _ in 0..48 {
            model.observe(9, 50_000, 150, 201);
        }
        assert!(model.estimate(9, 50_000, 201).execution_us < 1_000);

        // A genuinely slow bucket is NOT clamped down to the cold prior.
        for _ in 0..MIN_COLD_TIME_SAMPLES {
            model.observe_cold_time(100_000, 4_000, 300);
        }
        let slow = model.estimate(42, 100_000, 300).execution_us;
        assert_eq!(slow, 6_150);
    }

    #[test]
    fn calibrated_profiles_persist_across_windows_fence_baseline_and_prefer_evicting_unlearned() {
        let mut model = ExecutionModel::new(4);
        model.set_calibrated(true);

        // Warm a learned per-shape profile at slot 100.
        for _ in 0..MIN_SAMPLES {
            model.observe(10, 40_000, 120, 100);
        }

        // Still learned across a multi-window gap (> MAX_AGE_SLOTS=64) up to CALIBRATED_COLD_MAX_AGE_SLOTS.
        let across_windows = model.estimate(10, 200_000, 44_412);
        assert!(across_windows.learned);
        assert_eq!(across_windows.cost, 50_000);
        assert_eq!(across_windows.execution_us, 200); // (120 + 30).max(120) + 50

        // Dynamically fencing back to baseline (e.g. BAM takeover) ignores profiles older than 64 slots
        // without wiping the persisted entry.
        let fenced = model.estimate_with_mode(10, 200_000, 44_412, false);
        assert!(!fenced.learned);
        assert_eq!(fenced.cost, 200_000);
        assert!(model.estimate_with_mode(10, 200_000, 44_412, true).learned);

        // Expires past CALIBRATED_COLD_MAX_AGE_SLOTS and on slot regression.
        assert!(model.estimate(10, 200_000, 200_100).learned);
        assert!(!model.estimate(10, 200_000, 200_101).learned);
        assert!(!model.estimate(10, 200_000, 99).learned);

        // One-sample churn evicts unlearned profiles before evicting hot learned profiles.
        model.observe(11, 80_000, 200, 101);
        model.observe(12, 80_000, 200, 101);
        model.observe(13, 80_000, 200, 101);
        assert_eq!(model.len(), 4);
        model.observe(14, 80_000, 200, 102);
        assert_eq!(model.len(), 4);
        assert!(
            model.estimate(10, 200_000, 102).learned,
            "hot learned profile should survive one-sample churn"
        );
        assert!(!model.observations.contains_key(&11));
    }
}
