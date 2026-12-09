use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ThroneCapabilities {
    #[serde(default)]
    pub headless: bool,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub tun: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ThroneInbound {
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThroneProfile {
    pub id: i64,
    #[serde(default)]
    pub group: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub latency_ms: i64,
    #[serde(default)]
    pub ip_out: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub download_bps: i64,
    #[serde(default)]
    pub upload_bps: i64,
    #[serde(default)]
    pub traffic_down: u64,
    #[serde(default)]
    pub traffic_up: u64,
}

impl ThroneProfile {
    pub fn is_fake_green(&self) -> bool {
        self.latency_ms > 0 && (self.download_bps < 0 || self.upload_bps < 0)
    }

    pub fn format_bps(bps: i64) -> String {
        if bps < 0 {
            "FAILED".to_string()
        } else if bps == 0 {
            "-".to_string()
        } else {
            format!("{:.1} Mbps", bps as f64 / 1_000_000.0)
        }
    }
    pub fn display_name(&self) -> String {
        let t = self.name.trim();
        if t.is_empty() {
            format!("Profile #{}", self.id)
        } else {
            t.to_string()
        }
    }

    pub fn menu_label(&self) -> String {
        let name = self.display_name();
        let chars: Vec<char> = name.chars().collect();
        if chars.len() <= 14 {
            name
        } else {
            let truncated: String = chars.into_iter().take(13).collect();
            format!("{truncated}…")
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThroneRoute {
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub in_use: bool,
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ThroneStatus {
    #[serde(default)]
    pub capabilities: ThroneCapabilities,
    #[serde(default)]
    pub core: bool,
    pub degraded: Option<String>,
    #[serde(default)]
    pub inbound: ThroneInbound,
    #[serde(default)]
    pub kill_switch: String,
    pub kill_switch_error: Option<String>,
    #[serde(default)]
    pub last_profile_id: i64,
    pub profile: Option<ThroneProfile>,
    #[serde(default)]
    pub restart_needed: bool,
    pub route: Option<ThroneRoute>,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub system_proxy: bool,
    #[serde(default)]
    pub tun: bool,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfilesResponse {
    #[serde(default)]
    pub profiles: Vec<ThroneProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutesResponse {
    #[serde(default)]
    pub routes: Vec<ThroneRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub time: i64,
    #[serde(default)]
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LogsResponse {
    #[serde(default)]
    pub instance: String,
    #[serde(default)]
    pub cursor: u64,
    #[serde(default)]
    pub lines: Vec<LogLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficDirection {
    #[serde(default)]
    pub up: u64,
    #[serde(default)]
    pub down: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveStats {
    #[serde(default)]
    pub proxy: TrafficDirection,
    #[serde(default)]
    pub direct: TrafficDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestJob {
    #[serde(default)]
    pub id: serde_json::Value,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub state: String,
}
