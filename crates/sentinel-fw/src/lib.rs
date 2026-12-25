pub mod linux_nft;
pub mod macos_pf;
pub(crate) mod unix_hooks;
pub mod windows_wfp;

use anyhow::Result;
use sentinel_core::{FirewallConfig, SentinelConfig};

#[derive(Debug, Clone)]
pub struct GuardSnapshot {
    pub fallback_active: bool,
    pub native_guard: Option<bool>,
    pub coexistence_active: bool,
    pub coexistence_rules: usize,
    pub active_interface: Option<String>,
}

pub trait FirewallBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn render_rules(&self, cfg: &FirewallConfig, bypass_active: bool) -> String;
    fn ensure_guard(&mut self, cfg: &FirewallConfig, bypass_active: bool) -> Result<GuardSnapshot>;
    fn flush_all(&mut self) -> Result<()>;
    fn update_throne_app_path(&mut self, _path: &str) {}
    fn update_sentinel_user(&mut self, _user: &str) {}
    /// Emergency best-effort flush of Throne's own native guard anchors (e.g. if Throne API is frozen during bypass/unlock).
    fn flush_native_guards(&mut self) -> Result<()> {
        Ok(())
    }
}

pub fn create_platform_backend_for_config(cfg: &SentinelConfig) -> Box<dyn FirewallBackend> {
    let mut backend = create_platform_backend();
    backend.update_throne_app_path(&cfg.throne.app_path);
    backend.update_sentinel_user(&cfg.sentinel.user);
    backend
}

pub fn create_platform_backend() -> Box<dyn FirewallBackend> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos_pf::MacosPfBackend::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux_nft::LinuxNftBackend::new())
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows_wfp::WindowsWfpBackend::new())
    }
}
