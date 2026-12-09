use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub at: i64,
    pub version: String,
    pub backend: String,
    #[serde(default)]
    pub active_interface: Option<String>,
    pub fallback_active: bool,
    pub native_guard: Option<bool>,
    pub bypass_until: Option<i64>,
    pub bypass_reason: Option<String>,
    #[serde(default)]
    pub paused_direct: bool,
    pub coexistence_active: bool,
    pub coexistence_rules: usize,
    pub last_error: Option<String>,
}

impl DaemonStatus {
    pub fn bypass_remaining_secs(&self) -> Option<i64> {
        let until = self.bypass_until?;
        let now = unix_now();
        if until > now { Some(until - now) } else { None }
    }

    pub fn load(path: &str) -> Option<Self> {
        let raw = std::fs::read_to_string(path).ok()?;
        serde_json::from_str::<Self>(&raw).ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlRequest {
    Ping,
    Status,
    Bypass { duration_secs: u64, reason: String },
    PauseDirect,
    Lock,
    ReloadConfig,
    RestartThrone,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<DaemonStatus>,
}

impl ControlResponse {
    pub fn ok(msg: impl Into<String>, status: Option<DaemonStatus>) -> Self {
        Self {
            ok: true,
            message: msg.into(),
            status,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: msg.into(),
            status: None,
        }
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
