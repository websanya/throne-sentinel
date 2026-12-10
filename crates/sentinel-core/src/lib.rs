pub mod config;
pub mod ipc;
pub mod version;
#[cfg(target_os = "windows")]
pub mod windows_trust;

pub use config::{
    CoexistenceConfig, FirewallConfig, SentinelConfig, SentinelSection, ThroneConfig,
};
pub use ipc::{ControlRequest, ControlResponse, DaemonStatus};
pub use version::is_newer_version;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
