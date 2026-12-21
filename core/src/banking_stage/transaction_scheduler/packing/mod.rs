//! Local packing extension. Keep release-specific APIs in `compat` and small upstream hooks.
pub(crate) mod cold_trial;
pub(crate) mod compat;
mod lock_wait_index;
mod metrics;
mod model;
mod plan;
mod scheduler;
mod work;

pub use work::PackingWork;
pub(crate) use {
    metrics::WakeReason,
    scheduler::{
        DEFAULT_BUSY_COALESCE_US, MAX_NONCE_DWELL_US, PackingConfig, PackingScheduler,
        may_qualify_for_pacing_exception,
    },
};
