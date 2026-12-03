//! Shared transport startup and cleanup custody for Aster.

#![forbid(unsafe_code)]

#[allow(dead_code)]
mod cleanup;
mod iroh;
#[allow(dead_code)]
mod runtime;

pub use iroh::{IrohStartup, IrohStartupError};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use runtime::RuntimeTestControl;
pub use runtime::{
    AsterRuntimeConfig, AsterRuntimeShutdownError, AsterRuntimeStartupError, RunningAsterRuntime,
    start_aster_runtime, start_aster_runtime_with_forwarding,
};

/// Concrete startup coordination used only by the agent integration.
#[cfg(feature = "agent-startup-internal")]
#[doc(hidden)]
pub mod agent_startup_internal {
    pub use crate::runtime::{
        StartupCancellation, start_aster_runtime_with_cancellation_and_forwarding,
    };
}

/// Keeps the source runtime alive until retained cleanup no longer depends on it.
/// Permanently quarantined custody can remain after this function returns.
pub fn wait_for_retained_cleanup() {
    cleanup::wait_for_process_cleanup();
}

#[cfg(target_os = "linux")]
pub mod btle;

#[cfg(all(test, target_os = "linux"))]
mod btle_tests;
#[cfg(test)]
mod cleanup_tests;
#[cfg(test)]
mod runtime_tests;
#[cfg(test)]
mod test_support;
