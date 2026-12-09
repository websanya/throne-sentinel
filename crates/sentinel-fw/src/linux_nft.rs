use crate::{FirewallBackend, GuardSnapshot};
use anyhow::{Result, bail};
use sentinel_core::FirewallConfig;

pub struct LinuxNftBackend;

impl LinuxNftBackend {
    pub fn new() -> Self {
        Self
    }

    pub fn render_nft_rules(cfg: &FirewallConfig, bypass_active: bool) -> String {
        if bypass_active {
            return "# throne-sentinel: temporary timed bypass active\n".to_string();
        }
        let lan4 = cfg.lan_v4.join(", ");
        let lan6 = cfg.lan_v6.join(", ");
        let mut s = String::new();
        s.push_str("table inet throne_sentinel {\n");
        s.push_str("    chain output {\n");
        s.push_str("        type filter hook output priority filter + 10; policy drop;\n");
        s.push_str("        oifname \"lo\" accept\n");
        s.push_str("        ct state established,related accept\n");
        s.push_str(&format!("        ip daddr {{ {lan4} }} accept\n"));
        s.push_str(&format!("        ip6 daddr {{ {lan6} }} accept\n"));
        for cidr in &cfg.allow_cidrs {
            if cidr.contains(':') {
                s.push_str(&format!("        ip6 daddr {cidr} accept\n"));
            } else {
                s.push_str(&format!("        ip daddr {cidr} accept\n"));
            }
        }
        for iface in &cfg.coexistence.allow_interfaces {
            s.push_str(&format!("        oifname \"{iface}\" accept\n"));
        }
        if cfg.block_dns_leaks {
            s.push_str("        udp dport { 53, 853 } drop\n");
            s.push_str("        tcp dport { 53, 853 } drop\n");
        }
        s.push_str("    }\n}\n");
        s
    }
}

impl Default for LinuxNftBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallBackend for LinuxNftBackend {
    fn backend_name(&self) -> &'static str {
        "linux-nftables"
    }

    fn render_rules(&self, cfg: &FirewallConfig, bypass_active: bool) -> String {
        Self::render_nft_rules(cfg, bypass_active)
    }

    fn ensure_guard(
        &mut self,
        _cfg: &FirewallConfig,
        _bypass_active: bool,
    ) -> Result<GuardSnapshot> {
        bail!("linux-nftables enforcement is scheduled for v0.2 (after real Linux validation)")
    }

    fn flush_all(&mut self) -> Result<()> {
        Ok(())
    }
}
