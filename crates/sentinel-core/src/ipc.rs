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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressRouting {
    ViaProxy,
    DirectAllowed,
    BlockedOrUnknown,
}

/// Decides whether update checks and egress probes should use the Throne proxy,
/// connect directly, or fail closed. Allows direct only when the daemon is
/// freshly paused/bypassed or confirmed stopped/absent (with kill switch not armed).
pub fn classify_egress_routing(
    daemon: Option<&DaemonStatus>,
    daemon_confirmed_stopped: bool,
    throne_connected: bool,
    throne_known_disconnected: bool,
    throne_ks_armed: bool,
) -> EgressRouting {
    if throne_connected {
        return EgressRouting::ViaProxy;
    }
    if throne_ks_armed {
        return EgressRouting::BlockedOrUnknown;
    }
    if let Some(d) = daemon {
        let fresh = (unix_now() - d.at).abs() <= 120;
        if fresh && (d.paused_direct || d.bypass_remaining_secs().is_some()) {
            return EgressRouting::DirectAllowed;
        }
        if daemon_confirmed_stopped && throne_known_disconnected {
            return EgressRouting::DirectAllowed;
        }
        return EgressRouting::BlockedOrUnknown;
    }
    if daemon_confirmed_stopped {
        return EgressRouting::DirectAllowed;
    }
    EgressRouting::BlockedOrUnknown
}

#[cfg(test)]
mod egress_routing_tests {
    use super::*;

    fn daemon_with(at: i64, paused_direct: bool, bypass_until: Option<i64>) -> DaemonStatus {
        DaemonStatus {
            at,
            version: "0.4.2".into(),
            backend: "wfp".into(),
            active_interface: None,
            fallback_active: true,
            native_guard: Some(true),
            bypass_until,
            bypass_reason: None,
            paused_direct,
            coexistence_active: false,
            coexistence_rules: 0,
            last_error: None,
        }
    }

    #[test]
    fn connected_throne_routes_via_proxy() {
        assert_eq!(
            classify_egress_routing(None, false, true, false, false),
            EgressRouting::ViaProxy
        );
    }

    #[test]
    fn kill_switch_armed_blocks_even_when_daemon_stopped() {
        assert_eq!(
            classify_egress_routing(None, true, false, true, true),
            EgressRouting::BlockedOrUnknown
        );
    }

    #[test]
    fn fresh_paused_direct_allows_direct() {
        let d = daemon_with(unix_now(), true, None);
        assert_eq!(
            classify_egress_routing(Some(&d), false, false, false, false),
            EgressRouting::DirectAllowed
        );
    }

    #[test]
    fn fresh_active_bypass_allows_direct() {
        let d = daemon_with(unix_now(), false, Some(unix_now() + 300));
        assert_eq!(
            classify_egress_routing(Some(&d), false, false, false, false),
            EgressRouting::DirectAllowed
        );
    }

    #[test]
    fn confirmed_stopped_allows_direct_when_safe() {
        let stale = daemon_with(unix_now() - 3600, false, None);
        assert_eq!(
            classify_egress_routing(Some(&stale), true, false, true, false),
            EgressRouting::DirectAllowed
        );
        assert_eq!(
            classify_egress_routing(None, true, false, false, false),
            EgressRouting::DirectAllowed
        );
    }

    #[test]
    fn unknown_state_fails_closed() {
        assert_eq!(
            classify_egress_routing(None, false, false, false, false),
            EgressRouting::BlockedOrUnknown
        );
        let stale_guard = daemon_with(unix_now() - 3600, false, None);
        assert_eq!(
            classify_egress_routing(Some(&stale_guard), false, false, true, false),
            EgressRouting::BlockedOrUnknown
        );
    }
}
