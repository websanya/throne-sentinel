use crate::types::ThroneStatus;
use sentinel_core::{SentinelConfig, config::DEFAULT_EGRESS_ENDPOINTS};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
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
    #[serde(default)]
    pub endpoint: Option<String>,
    pub error: Option<String>,
}

/// Resolves the live Throne mixed/HTTP inbound proxy address from `/v1/status` when active,
/// falling back to the configured `throne.proxy_addr`.
pub fn effective_proxy_addr(cfg: &SentinelConfig, status: Option<&ThroneStatus>) -> String {
    if let Some(st) = status
        && st.inbound.enabled
        && st.inbound.port > 0
    {
        let raw_host = st.inbound.address.trim();
        let host = match raw_host {
            "" | "0.0.0.0" | "::" | "[::]" => "127.0.0.1".to_string(),
            h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
            h => h.to_string(),
        };
        return format!("{host}:{}", st.inbound.port);
    }
    cfg.throne.proxy_addr.clone()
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
        let ip_bin = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]
            .into_iter()
            .find(|p| std::path::Path::new(p).is_file())
            .unwrap_or("ip");
        let mut any_checked = false;
        for args in [
            ["-4", "route", "show", "default"].as_slice(),
            ["-6", "route", "show", "default"].as_slice(),
        ] {
            if let Ok(out) = Command::new(ip_bin).args(args).output()
                && out.status.success()
            {
                any_checked = true;
                if !out.stdout.is_empty() {
                    return true;
                }
            }
        }
        !any_checked
    }
    #[cfg(target_os = "windows")]
    {
        use std::{ptr, slice};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            FreeMibTable, GetIfTable2, GetIpForwardTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2,
            MIB_IPFORWARD_ROW2,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
        let mut routes = ptr::null_mut();
        let mut interfaces = ptr::null_mut();
        // SAFETY: IP Helper supplies valid tables on success; each is freed exactly once.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if GetIpForwardTable2(AF_UNSPEC, &mut routes) != 0 || routes.is_null() {
                return false;
            }
            if GetIfTable2(&mut interfaces) != 0 || interfaces.is_null() {
                FreeMibTable(routes.cast());
                return false;
            }
            let routes_slice = slice::from_raw_parts(
                ptr::addr_of!((*routes).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*routes).NumEntries as usize,
            );
            let interface_slice = slice::from_raw_parts(
                ptr::addr_of!((*interfaces).Table).cast::<MIB_IF_ROW2>(),
                (*interfaces).NumEntries as usize,
            );
            let found = routes_slice.iter().any(|route| {
                let family = route.DestinationPrefix.Prefix.si_family;
                route.DestinationPrefix.PrefixLength == 0
                    && (family == AF_INET || family == AF_INET6)
                    && interface_slice.iter().any(|iface| {
                        iface.InterfaceIndex == route.InterfaceIndex
                            && iface.OperStatus == IfOperStatusUp
                            && iface.Type != IF_TYPE_SOFTWARE_LOOPBACK
                    })
            });
            FreeMibTable(interfaces.cast());
            FreeMibTable(routes.cast());
            found
        }
    }
}

fn parse_valid_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

pub(crate) fn parse_egress_body(body: &str) -> Option<(String, Option<String>, Option<String>)> {
    // 1. Cloudflare `cdn-cgi/trace` key=value format
    let mut ip = None;
    let mut loc = None;
    let mut colo = None;
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = parse_valid_ip(v);
        } else if let Some(v) = line.strip_prefix("loc=") {
            let t = v.trim();
            if !t.is_empty() {
                loc = Some(t.to_string());
            }
        } else if let Some(v) = line.strip_prefix("colo=") {
            let t = v.trim();
            if !t.is_empty() {
                colo = Some(t.to_string());
            }
        }
    }
    if let Some(valid_ip) = ip {
        return Some((valid_ip, loc, colo));
    }

    // 2. JSON fallback format (`{"ip":"..."}` e.g. api.ipify.org?format=json or ifconfig.co/json)
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body)
        && let Some(ip_str) = val
            .get("ip")
            .and_then(|v| v.as_str())
            .and_then(parse_valid_ip)
    {
        let loc_val = val
            .get("loc")
            .or_else(|| val.get("country_iso"))
            .or_else(|| val.get("country"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let colo_val = val
            .get("colo")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        return Some((ip_str, loc_val, colo_val));
    }

    None
}

fn build_egress_agent(proxy_addr: Option<&str>) -> ureq::Agent {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(3)))
        .timeout_recv_body(Some(Duration::from_secs(4)))
        .timeout_global(Some(Duration::from_secs(5)));

    if let Some(addr) = proxy_addr
        && !addr.trim().is_empty()
    {
        let proxy_url = if addr.contains("://") {
            addr.to_string()
        } else {
            format!("http://{addr}")
        };
        if let Ok(p) = ureq::Proxy::new(&proxy_url) {
            cfg = cfg.proxy(Some(p));
        }
    }

    cfg.build().into()
}

pub(crate) fn probe_egress_endpoints_inner(
    proxy_addr: Option<&str>,
    endpoints: &[String],
) -> EgressResult {
    let agent = build_egress_agent(proxy_addr);
    let default_list: Vec<String> = DEFAULT_EGRESS_ENDPOINTS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let targets: &[String] = if endpoints.is_empty() {
        &default_list
    } else {
        endpoints
    };

    let mut last_error = String::from("no egress endpoints configured");

    for url in targets {
        let started = Instant::now();
        match agent.get(url).call() {
            Ok(resp) => match resp
                .into_body()
                .with_config()
                .limit(MAX_EGRESS_BODY_BYTES)
                .read_to_string()
            {
                Ok(body) => {
                    let ms = started.elapsed().as_millis() as u64;
                    if let Some((ip, loc, colo)) = parse_egress_body(&body) {
                        return EgressResult {
                            ok: true,
                            offline: false,
                            ip: Some(ip),
                            loc,
                            colo,
                            latency_ms: Some(ms),
                            endpoint: Some(url.clone()),
                            error: None,
                        };
                    }
                    last_error = format!("{url}: unexpected response body");
                }
                Err(e) => {
                    last_error = format!("{url}: {e}");
                }
            },
            Err(e) => {
                last_error = format!("{url}: {e}");
            }
        }
    }

    EgressResult {
        ok: false,
        offline: false,
        ip: None,
        loc: None,
        colo: None,
        latency_ms: None,
        endpoint: None,
        error: Some(last_error),
    }
}

pub fn probe_egress_with_endpoints(proxy_addr: Option<&str>, endpoints: &[String]) -> EgressResult {
    if !has_default_route() {
        return EgressResult {
            ok: false,
            offline: true,
            ip: None,
            loc: None,
            colo: None,
            latency_ms: None,
            endpoint: None,
            error: Some("no default network route (network offline)".to_string()),
        };
    }
    probe_egress_endpoints_inner(proxy_addr, endpoints)
}

pub fn probe_egress_for_config(
    cfg: &SentinelConfig,
    status: Option<&ThroneStatus>,
) -> EgressResult {
    let proxy = effective_proxy_addr(cfg, status);
    probe_egress_with_endpoints(Some(&proxy), &cfg.throne.egress_endpoints)
}

pub fn probe_egress(proxy_addr: Option<&str>) -> EgressResult {
    probe_egress_with_endpoints(proxy_addr, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ThroneInbound;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn spawn_http_once(status_line: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{addr}/probe")
    }

    #[test]
    fn effective_proxy_addr_prefers_live_inbound_and_normalizes_wildcard() {
        let cfg = SentinelConfig::default();

        let st_wildcard = ThroneStatus {
            inbound: ThroneInbound {
                address: "0.0.0.0".into(),
                enabled: true,
                port: 2081,
            },
            ..Default::default()
        };
        assert_eq!(
            effective_proxy_addr(&cfg, Some(&st_wildcard)),
            "127.0.0.1:2081"
        );

        let st_v6 = ThroneStatus {
            inbound: ThroneInbound {
                address: "::1".into(),
                enabled: true,
                port: 2082,
            },
            ..Default::default()
        };
        assert_eq!(effective_proxy_addr(&cfg, Some(&st_v6)), "[::1]:2082");

        let st_disabled = ThroneStatus {
            inbound: ThroneInbound {
                address: "127.0.0.1".into(),
                enabled: false,
                port: 2081,
            },
            ..Default::default()
        };
        assert_eq!(
            effective_proxy_addr(&cfg, Some(&st_disabled)),
            cfg.throne.proxy_addr
        );
        assert_eq!(effective_proxy_addr(&cfg, None), cfg.throne.proxy_addr);
    }

    #[test]
    fn probe_egress_falls_back_across_trace_and_json_endpoints() {
        let bad_503 = spawn_http_once("503 Service Unavailable", "upstream error");
        let bad_html = spawn_http_once("200 OK", "<html>captive portal</html>");
        let ok_json = spawn_http_once("200 OK", r#"{"ip":"203.0.113.42","country_iso":"NL"}"#);

        let res = probe_egress_endpoints_inner(None, &[bad_503, bad_html, ok_json.clone()]);
        assert!(res.ok);
        assert!(!res.offline);
        assert_eq!(res.ip.as_deref(), Some("203.0.113.42"));
        assert_eq!(res.loc.as_deref(), Some("NL"));
        assert_eq!(res.endpoint.as_deref(), Some(ok_json.as_str()));

        let ok_trace = spawn_http_once("200 OK", "fl=1\nip=198.51.100.7\nloc=CZ\ncolo=PRG\n");
        let res2 = probe_egress_endpoints_inner(None, std::slice::from_ref(&ok_trace));
        assert!(res2.ok);
        assert_eq!(res2.ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(res2.loc.as_deref(), Some("CZ"));
        assert_eq!(res2.colo.as_deref(), Some("PRG"));
        assert_eq!(res2.endpoint.as_deref(), Some(ok_trace.as_str()));

        let fail_only = spawn_http_once("502 Bad Gateway", "bad gateway");
        let res3 = probe_egress_endpoints_inner(None, &[fail_only]);
        assert!(!res3.ok);
        assert!(res3.error.is_some());
    }
}
