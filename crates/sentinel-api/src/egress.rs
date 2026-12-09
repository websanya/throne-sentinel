use serde::{Deserialize, Serialize};
#[cfg(not(target_os = "windows"))]
use std::process::Command;
use std::time::{Duration, Instant};

const MAX_EGRESS_BODY_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressResult {
    pub ok: bool,
    pub offline: bool,
    pub ip: Option<String>,
    pub loc: Option<String>,
    pub colo: Option<String>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

pub fn has_default_route() -> bool {
    #[cfg(target_os = "macos")]
    {
        Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .map(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).contains("interface:")
            })
            .unwrap_or(true)
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .map(|o| o.status.success() && !o.stdout.is_empty())
            .unwrap_or(true)
    }
    #[cfg(target_os = "windows")]
    {
        true
    }
}

pub fn probe_egress(proxy_addr: Option<&str>) -> EgressResult {
    if !has_default_route() {
        return EgressResult {
            ok: false,
            offline: true,
            ip: None,
            loc: None,
            colo: None,
            latency_ms: None,
            error: Some("no default network route (network offline)".to_string()),
        };
    }

    let mut cfg = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(4)))
        .timeout_recv_body(Some(Duration::from_secs(5)))
        .timeout_global(Some(Duration::from_secs(6)));

    if let Some(addr) = proxy_addr {
        if !addr.trim().is_empty() {
            let proxy_url = if addr.contains("://") {
                addr.to_string()
            } else {
                format!("http://{addr}")
            };
            if let Ok(p) = ureq::Proxy::new(&proxy_url) {
                cfg = cfg.proxy(Some(p));
            }
        }
    }

    let agent: ureq::Agent = cfg.build().into();
    let started = Instant::now();
    match agent.get("https://1.1.1.1/cdn-cgi/trace").call() {
        Ok(resp) => match resp
            .into_body()
            .with_config()
            .limit(MAX_EGRESS_BODY_BYTES)
            .read_to_string()
        {
            Ok(body) => {
                let ms = started.elapsed().as_millis() as u64;
                let mut ip = None;
                let mut loc = None;
                let mut colo = None;
                for line in body.lines() {
                    if let Some(v) = line.strip_prefix("ip=") {
                        ip = Some(v.trim().to_string());
                    } else if let Some(v) = line.strip_prefix("loc=") {
                        loc = Some(v.trim().to_string());
                    } else if let Some(v) = line.strip_prefix("colo=") {
                        colo = Some(v.trim().to_string());
                    }
                }
                if ip.is_some() {
                    EgressResult {
                        ok: true,
                        offline: false,
                        ip,
                        loc,
                        colo,
                        latency_ms: Some(ms),
                        error: None,
                    }
                } else {
                    EgressResult {
                        ok: false,
                        offline: false,
                        ip: None,
                        loc: None,
                        colo: None,
                        latency_ms: Some(ms),
                        error: Some("unexpected trace response".to_string()),
                    }
                }
            }
            Err(e) => EgressResult {
                ok: false,
                offline: false,
                ip: None,
                loc: None,
                colo: None,
                latency_ms: None,
                error: Some(e.to_string()),
            },
        },
        Err(e) => EgressResult {
            ok: false,
            offline: false,
            ip: None,
            loc: None,
            colo: None,
            latency_ms: None,
            error: Some(e.to_string()),
        },
    }
}
