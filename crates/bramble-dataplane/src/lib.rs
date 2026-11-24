//! Linux kernel dataplane reconciliation (rtnetlink + nf_tables).
//!
//! Kernel-facing implementations are gated behind `#[cfg(target_os = "linux")]`
//! so the workspace compiles and tests cleanly on non-Linux dev machines.

use thiserror::Error;

/// Errors returned by dataplane reconciliation.
#[derive(Debug, Error)]
pub enum DataplaneError {
    #[error("dataplane operations require Linux")]
    UnsupportedPlatform,
}

/// Verify whether the current host supports the Linux dataplane.
pub const fn is_supported() -> bool {
    cfg!(target_os = "linux")
}
