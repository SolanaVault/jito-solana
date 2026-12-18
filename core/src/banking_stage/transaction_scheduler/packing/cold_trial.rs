//! Admission experiment for the final slot of a local indexed leader window.
use {
    super::compat::bam_disconnected,
    solana_clock::Slot,
    std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    },
};

pub(super) const MIN_PRIORITY_FEE: u64 = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ColdMode {
    Ab,
    AlwaysTreatment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ColdArm {
    Off,
    Control,
    Treatment,
}

impl ColdArm {
    pub fn is_final_slot(slot: Slot) -> bool {
        solana_runtime::leader_schedule_utils::remaining_slots_in_window(slot) == 1
    }

    fn for_final_slot(slot: Slot) -> Self {
        // Stable across restarts and replacement banks. Assignment is independent of fees.
        if solana_sha256_hasher::hash(&slot.to_le_bytes()).as_ref()[0] & 1 == 0 {
            Self::Control
        } else {
            Self::Treatment
        }
    }
}

/// One control or treatment observation on an exact bank. Queued treatment
/// singletons share earlier cutoffs and any BAM interruption with the scheduler.
pub(crate) struct ColdTrialBank {
    arm: ColdArm,
    origin: Instant,
    cutoff_ns: AtomicU64,
    bam: Arc<AtomicU8>,
    interrupted: AtomicBool,
}

impl ColdTrialBank {
    #[cfg(test)]
    pub(crate) fn for_slot(
        slot: Slot,
        origin: Instant,
        cutoff: Instant,
        bam: &Arc<AtomicU8>,
    ) -> Option<Self> {
        Self::for_slot_with_mode(slot, origin, cutoff, bam, ColdMode::Ab)
    }

    pub(crate) fn for_slot_with_mode(
        slot: Slot,
        origin: Instant,
        cutoff: Instant,
        bam: &Arc<AtomicU8>,
        mode: ColdMode,
    ) -> Option<Self> {
        if !ColdArm::is_final_slot(slot) || !bam_disconnected(bam) {
            return None;
        }
        let arm = match mode {
            ColdMode::Ab => ColdArm::for_final_slot(slot),
            ColdMode::AlwaysTreatment => ColdArm::Treatment,
        };
        Some(Self {
            arm,
            origin,
            cutoff_ns: AtomicU64::new(Self::offset_ns(origin, cutoff)),
            bam: bam.clone(),
            interrupted: AtomicBool::new(false),
        })
    }

    pub(super) fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Release);
    }

    pub(super) fn was_interrupted(&self) -> bool {
        self.interrupted.load(Ordering::Acquire)
    }

    pub(super) fn active_arm(&self) -> ColdArm {
        if !bam_disconnected(&self.bam) {
            self.interrupt();
        }
        if self.was_interrupted() {
            ColdArm::Off
        } else {
            self.arm
        }
    }

    fn offset_ns(origin: Instant, at: Instant) -> u64 {
        at.saturating_duration_since(origin)
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64
    }

    pub(crate) fn tighten_cutoff(&self, cutoff: Instant) {
        self.cutoff_ns
            .fetch_min(Self::offset_ns(self.origin, cutoff), Ordering::Release);
    }

    pub(super) fn can_start(&self, now: Instant, service_us: u64) -> bool {
        if self.active_arm() != ColdArm::Treatment {
            return false;
        }
        let cutoff_ns = self.cutoff_ns.load(Ordering::Acquire);
        cutoff_ns != 0
            && now
                .checked_add(Duration::from_micros(service_us))
                .is_some_and(|finish| {
                    finish.saturating_duration_since(self.origin) <= Duration::from_nanos(cutoff_ns)
                })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_observation_of_bam_closes_the_trial_for_the_rest_of_its_bank() {
        use crate::bam_dependencies::BamConnectionState::{Connecting, Disconnected};
        let now = Instant::now();
        let bam: Arc<AtomicU8> = Arc::default();
        let trial = ColdTrialBank::for_slot(3, now, now + Duration::from_secs(1), &bam).unwrap();
        assert!(trial.can_start(now, 1_000));
        bam.store(Connecting as u8, Ordering::Release);
        assert!(!trial.can_start(now, 1_000));
        bam.store(Disconnected as u8, Ordering::Release);
        assert!(!trial.can_start(now, 1_000));
        assert!(trial.was_interrupted());
    }

    #[test]
    fn cutoff_is_inclusive_to_the_nanosecond_and_can_only_shorten() {
        let now = Instant::now();
        let trial =
            ColdTrialBank::for_slot(3, now, now + Duration::from_millis(2), &Arc::default())
                .unwrap();
        let start = now + Duration::from_millis(1);
        assert!(trial.can_start(start, 1_000));
        assert!(!trial.can_start(start + Duration::from_nanos(1), 1_000));
        trial.tighten_cutoff(start);
        trial.tighten_cutoff(start + Duration::from_secs(1));
        assert!(!trial.can_start(start, 1_000));
        assert!(trial.can_start(now, 1_000));
    }

    #[test]
    fn always_treatment_assigns_every_final_slot_and_preserves_bam_and_cutoff_guards() {
        use crate::bam_dependencies::BamConnectionState::Connecting;
        let now = Instant::now();
        let cutoff = now + Duration::from_millis(5);
        let control_slot = (0u64..1_000)
            .find(|&slot| {
                ColdArm::is_final_slot(slot) && ColdArm::for_final_slot(slot) == ColdArm::Control
            })
            .expect("expected a control-hashed final slot");
        let treatment_slot = (0u64..1_000)
            .find(|&slot| {
                ColdArm::is_final_slot(slot) && ColdArm::for_final_slot(slot) == ColdArm::Treatment
            })
            .expect("expected a treatment-hashed final slot");
        assert!(
            ColdTrialBank::for_slot_with_mode(
                control_slot - 1,
                now,
                cutoff,
                &Arc::default(),
                ColdMode::AlwaysTreatment,
            )
            .is_none()
        );
        for slot in [control_slot, treatment_slot] {
            let bam: Arc<AtomicU8> = Arc::default();
            let trial = ColdTrialBank::for_slot_with_mode(
                slot,
                now,
                cutoff,
                &bam,
                ColdMode::AlwaysTreatment,
            )
            .unwrap();
            assert_eq!(trial.active_arm(), ColdArm::Treatment);
            assert!(trial.can_start(now, 4_000));
            assert!(!trial.can_start(now, 6_000));
            trial.tighten_cutoff(now + Duration::from_millis(2));
            assert!(!trial.can_start(now, 4_000));
            bam.store(Connecting as u8, Ordering::Release);
            assert!(!trial.can_start(now, 1_000));
            assert!(trial.was_interrupted());
        }
    }
}
