use crate::{FirewallBackend, GuardSnapshot};
use anyhow::{Result, bail};
use sentinel_core::FirewallConfig;

pub struct WindowsWfpBackend;

impl WindowsWfpBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsWfpBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallBackend for WindowsWfpBackend {
    fn backend_name(&self) -> &'static str {
        "windows-wfp"
    }

    fn render_rules(&self, _cfg: &FirewallConfig, _bypass_active: bool) -> String {
        "# Windows Filtering Platform sublayer planned for v0.3\n".to_string()
    }

    fn ensure_guard(
        &mut self,
        _cfg: &FirewallConfig,
        _bypass_active: bool,
    ) -> Result<GuardSnapshot> {
        bail!("windows-wfp enforcement is scheduled for v0.3 (after real Windows validation)")
    }

    fn flush_all(&mut self) -> Result<()> {
        Ok(())
    }
}
