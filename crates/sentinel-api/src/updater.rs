use anyhow::{Context, Result, anyhow, bail};
use sentinel_core::{APP_VERSION, is_newer_version};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

pub const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_CHECKSUM_FILE_BYTES: u64 = 256 * 1024;
pub const MAX_ZIP_ENTRIES: usize = 4096;
pub const MAX_ZIP_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size: u64,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub repo: String,
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub asset: Option<ReleaseAssetInfo>,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    digest: Option<String>,
}

fn user_agent() -> String {
    format!("throne-sentinel/{APP_VERSION}")
}

fn build_agent(proxy_addr: Option<&str>, timeout_secs: u64) -> ureq::Agent {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(8)))
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .max_redirects(5);
    if let Some(addr) = proxy_addr
        && !addr.trim().is_empty()
    {
        let url = if addr.contains("://") {
            addr.to_string()
        } else {
            format!("http://{addr}")
        };
        if let Ok(p) = ureq::Proxy::new(&url) {
            cfg = cfg.proxy(Some(p));
        }
    }
    cfg.build().into()
}

pub fn platform_asset_matchers() -> (&'static str, &'static str) {
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "windows"
    };
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    };
    (os, arch)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse_sha256sums(content: &str, asset_name: &str) -> Option<String> {
    let wanted = asset_name.trim();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(file_raw) = parts.next() else {
            continue;
        };
        let file_clean = file_raw.trim_start_matches('*').trim_start_matches("./");
        let base = Path::new(file_clean)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(file_clean);
        if (file_clean == wanted || base == wanted) && is_valid_sha256_hex(hash) {
            return Some(hash.to_lowercase());
        }
    }
    None
}

fn find_checksum_asset(assets: &[GhAsset]) -> Option<&GhAsset> {
    assets.iter().find(|a| {
        let lower = a.name.to_lowercase();
        lower == "sha256sums.txt"
            || lower == "sha256sums"
            || lower == "checksums.txt"
            || lower.ends_with(".sha256")
    })
}

fn fetch_checksum_for_asset(
    checksum_url: &str,
    asset_name: &str,
    proxy_addr: Option<&str>,
) -> Option<String> {
    if !checksum_url.starts_with("https://") {
        return None;
    }
    let agent = build_agent(proxy_addr, 15);
    let resp = agent
        .get(checksum_url)
        .header("User-Agent", &user_agent())
        .call()
        .ok()?;
    let body = resp
        .into_body()
        .with_config()
        .limit(MAX_CHECKSUM_FILE_BYTES)
        .read_to_string()
        .ok()?;
    parse_sha256sums(&body, asset_name)
}

fn pick_matching_asset(assets: &[GhAsset], proxy_addr: Option<&str>) -> Option<ReleaseAssetInfo> {
    let (os, arch) = platform_asset_matchers();
    let preferred_patterns: Vec<String> = match (os, arch) {
        ("macos", "arm64") => vec!["macos-arm64.zip".into(), "darwin-arm64".into()],
        ("macos", "amd64") => vec!["macos-amd64.zip".into(), "darwin-amd64".into()],
        ("linux", "arm64") => vec!["linux-arm64.zip".into()],
        ("linux", "amd64") => vec!["linux-amd64.zip".into()],
        ("windows", "arm64") => vec!["windows-arm64.zip".into()],
        ("windows", "amd64") => vec!["windows64.zip".into(), "windows-amd64.zip".into()],
        _ => vec![],
    };

    for pat in &preferred_patterns {
        if let Some(a) = assets.iter().find(|a| {
            a.name.to_lowercase().contains(pat) && !a.name.to_lowercase().contains("legacy")
        }) {
            let mut sha = a
                .digest
                .as_deref()
                .and_then(|d| d.strip_prefix("sha256:"))
                .map(|s| s.to_lowercase())
                .filter(|s| is_valid_sha256_hex(s));
            if sha.is_none()
                && let Some(cs) = find_checksum_asset(assets)
            {
                sha = fetch_checksum_for_asset(&cs.browser_download_url, &a.name, proxy_addr);
            }
            return Some(ReleaseAssetInfo {
                name: a.name.clone(),
                download_url: a.browser_download_url.clone(),
                size: a.size,
                sha256: sha,
            });
        }
    }
    None
}

pub fn check_github_update(
    repo: &str,
    current_version: &str,
    proxy_addr: Option<&str>,
) -> Result<UpdateCheckResult> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let agent = build_agent(proxy_addr, 12);
    let resp = agent
        .get(&url)
        .header("User-Agent", &user_agent())
        .header("Accept", "application/vnd.github+json")
        .call()
        .with_context(|| format!("query GitHub releases for {repo}"))?;

    let rel: GhRelease = resp
        .into_body()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_json()
        .context("parse GitHub release JSON")?;
    let latest = rel.tag_name.trim_start_matches('v').to_string();
    let update_available = is_newer_version(current_version, &latest);
    let asset = pick_matching_asset(&rel.assets, proxy_addr);

    Ok(UpdateCheckResult {
        repo: repo.to_string(),
        current_version: current_version.to_string(),
        latest_version: latest,
        update_available,
        release_url: rel.html_url,
        asset,
    })
}

/// Fail-closed verified download: requires HTTPS URL, enforces max byte limit, and requires valid SHA-256.
pub fn download_verified_asset(
    asset: &ReleaseAssetInfo,
    dest_path: &Path,
    proxy_addr: Option<&str>,
) -> Result<String> {
    download_verified_asset_with_limit(asset, dest_path, proxy_addr, MAX_DOWNLOAD_BYTES)
}

pub fn download_verified_asset_with_limit(
    asset: &ReleaseAssetInfo,
    dest_path: &Path,
    proxy_addr: Option<&str>,
    max_bytes: u64,
) -> Result<String> {
    if !asset.download_url.starts_with("https://")
        && !asset.download_url.starts_with("http://127.0.0.1:")
    {
        bail!(
            "refusing insecure download URL for {}: must use https://",
            asset.name
        );
    }

    let expected_sha = asset
        .sha256
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| is_valid_sha256_hex(s))
        .with_context(|| {
            format!(
                "refusing unverified download for {}: release provides no valid SHA-256 digest or SHA256SUMS.txt entry",
                asset.name
            )
        })?;

    if asset.size > max_bytes {
        bail!(
            "refusing download for {}: declared size {} exceeds {} byte limit",
            asset.name,
            asset.size,
            max_bytes
        );
    }

    let agent = build_agent(proxy_addr, 300);
    let resp = agent
        .get(&asset.download_url)
        .header("User-Agent", &user_agent())
        .call()
        .with_context(|| format!("download {}", asset.name))?;

    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = dest_path.with_extension("download.tmp");
    let mut reader = resp.into_body().into_reader();
    let mut out =
        File::create(&tmp_path).with_context(|| format!("create {}", tmp_path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            drop(out);
            let _ = std::fs::remove_file(&tmp_path);
            bail!(
                "download for {} aborted: stream exceeded {} byte limit",
                asset.name,
                max_bytes
            );
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.flush()?;
    drop(out);

    let actual_sha = hex::encode(hasher.finalize());
    if actual_sha != expected_sha {
        let _ = std::fs::remove_file(&tmp_path);
        bail!(
            "SHA-256 mismatch for {}: expected {}, got {}",
            asset.name,
            expected_sha,
            actual_sha
        );
    }

    std::fs::rename(&tmp_path, dest_path)
        .with_context(|| format!("move download to {}", dest_path.display()))?;
    Ok(actual_sha)
}

fn is_zip_symlink(unix_mode: Option<u32>) -> bool {
    unix_mode.is_some_and(|m| (m & 0o170000) == 0o120000)
}

#[cfg(any(windows, test))]
fn safe_windows_zip_component(name: &str) -> bool {
    if name.is_empty()
        || name.ends_with([' ', '.'])
        || name
            .chars()
            .any(|c| c.is_control() || r#"<>:"/\|?*"#.contains(c))
    {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return false;
    }
    !stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

fn safe_zip_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::Component;
        path.components().all(|part| {
            matches!(part, Component::Normal(name) if name.to_str().is_some_and(safe_windows_zip_component))
        })
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        true
    }
}

/// Inspect a zip archive before extraction: rejects path traversal, symlinks, excessive entry counts, and zip bombs.
pub fn inspect_zip_safe(zip_path: &Path) -> Result<()> {
    inspect_zip_safe_with_limits(zip_path, MAX_ZIP_ENTRIES, MAX_ZIP_TOTAL_BYTES)
}

pub fn inspect_zip_safe_with_limits(
    zip_path: &Path,
    max_entries: usize,
    max_total_bytes: u64,
) -> Result<()> {
    let f = File::open(zip_path).with_context(|| format!("open zip {}", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(f).context("read zip archive")?;
    if archive.len() > max_entries {
        bail!(
            "zip archive exceeds maximum entry count ({} > {})",
            archive.len(),
            max_entries
        );
    }
    let mut total_uncompressed: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        let entry_name = entry
            .name()
            .map(|n| n.into_owned())
            .unwrap_or_else(|_| format!("entry#{i}"));
        if !entry.enclosed_name().as_deref().is_some_and(safe_zip_path) {
            bail!("unsafe path in zip archive: {entry_name}");
        }
        if entry.is_symlink() || is_zip_symlink(entry.unix_mode()) {
            bail!("refusing symlink entry in zip archive: {entry_name}");
        }
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        if total_uncompressed > max_total_bytes {
            bail!(
                "zip archive exceeds uncompressed size limit ({} > {})",
                total_uncompressed,
                max_total_bytes
            );
        }
    }
    Ok(())
}

/// Safely extract a zip archive into `dest_dir` with zip-slip, symlink, zip-bomb, and setuid stripping protection.
pub fn extract_zip_safe(zip_path: &Path, dest_dir: &Path) -> Result<()> {
    extract_zip_safe_with_limits(zip_path, dest_dir, MAX_ZIP_ENTRIES, MAX_ZIP_TOTAL_BYTES)
}

pub fn extract_zip_safe_with_limits(
    zip_path: &Path,
    dest_dir: &Path,
    max_entries: usize,
    max_total_bytes: u64,
) -> Result<()> {
    inspect_zip_safe_with_limits(zip_path, max_entries, max_total_bytes)?;

    let f = File::open(zip_path).with_context(|| format!("open zip {}", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(f).context("read zip archive")?;
    std::fs::create_dir_all(dest_dir)?;

    let mut extracted_bytes: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        let entry_name = entry
            .name()
            .map(|n| n.into_owned())
            .unwrap_or_else(|_| format!("entry#{i}"));
        let Some(rel) = entry.enclosed_name() else {
            bail!("unsafe path in zip archive: {entry_name}");
        };
        if !safe_zip_path(&rel) {
            bail!("unsafe path in zip archive: {entry_name}");
        }
        if entry.is_symlink() || is_zip_symlink(entry.unix_mode()) {
            bail!("refusing symlink entry in zip archive: {entry_name}");
        }
        let out_path = dest_dir.join(&rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let remaining = max_total_bytes.saturating_sub(extracted_bytes);
            #[cfg(unix)]
            let mode_opt = entry.unix_mode();
            let mut limited = entry.take(remaining.saturating_add(1));
            let mut out = File::create(&out_path)?;
            let copied = std::io::copy(&mut limited, &mut out)?;
            extracted_bytes = extracted_bytes.saturating_add(copied);
            if extracted_bytes > max_total_bytes {
                let _ = std::fs::remove_file(&out_path);
                bail!(
                    "zip extraction aborted: decompressed bytes exceeded {} byte limit",
                    max_total_bytes
                );
            }
            #[cfg(unix)]
            if let Some(mode) = mode_opt {
                use std::os::unix::fs::PermissionsExt;
                // Mask off setuid/setgid/sticky and world-write bits from archive metadata
                let safe_mode = (mode & 0o0755) | 0o0600;
                let _ =
                    std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(safe_mode));
            }
        }
    }
    if !dest_dir.exists() {
        return Err(anyhow!("extraction directory missing"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use zip::write::SimpleFileOptions;

    #[test]
    fn windows_zip_entries_reject_device_names_and_streams() {
        for name in [
            "NUL.txt",
            "aux ",
            "com¹.log",
            "LPT9",
            "file.exe:stream",
            "dir.",
            "..",
        ] {
            assert!(!safe_windows_zip_component(name), "{name}");
        }
        for name in ["Throne.exe", "config", "COM10", "Throne Core"] {
            assert!(safe_windows_zip_component(name), "{name}");
        }
    }

    fn sha256_hex(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        hex::encode(h.finalize())
    }

    fn serve_once_http(body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        format!("http://{addr}/asset.zip")
    }

    #[test]
    fn parses_standard_and_bsd_sha256sums() {
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let text = format!(
            "# comment\n{h1}  throne-sentinel-v0.1.0-macos-arm64.zip\n{h2} *./dist/Throne-1.4.6-macos-arm64.zip\n"
        );
        assert_eq!(
            parse_sha256sums(&text, "throne-sentinel-v0.1.0-macos-arm64.zip").as_deref(),
            Some(h1.as_str())
        );
        assert_eq!(
            parse_sha256sums(&text, "Throne-1.4.6-macos-arm64.zip").as_deref(),
            Some(h2.as_str())
        );
        assert_eq!(parse_sha256sums(&text, "missing.zip"), None);
    }

    #[test]
    fn download_fails_closed_on_missing_sha_insecure_url_mismatch_and_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out.zip");

        // 1. Insecure external HTTP refused
        let insecure = ReleaseAssetInfo {
            name: "a.zip".into(),
            download_url: "http://example.com/a.zip".into(),
            size: 4,
            sha256: Some("a".repeat(64)),
        };
        assert!(download_verified_asset(&insecure, &dest, None).is_err());

        // 2. Missing SHA-256 refused (fail-closed)
        let no_sha = ReleaseAssetInfo {
            name: "a.zip".into(),
            download_url:
                "https://github.com/websanya/throne-sentinel/releases/download/v0.1.0/a.zip".into(),
            size: 4,
            sha256: None,
        };
        assert!(download_verified_asset(&no_sha, &dest, None).is_err());

        // 3. Valid download succeeds and verifies SHA-256
        let payload = b"hello verified release payload".to_vec();
        let url_ok = serve_once_http(payload.clone());
        let asset_ok = ReleaseAssetInfo {
            name: "asset.zip".into(),
            download_url: url_ok,
            size: payload.len() as u64,
            sha256: Some(sha256_hex(&payload)),
        };
        let got_sha = download_verified_asset_with_limit(&asset_ok, &dest, None, 1024).unwrap();
        assert_eq!(got_sha, sha256_hex(&payload));
        assert_eq!(std::fs::read(&dest).unwrap(), payload);

        // 4. SHA-256 mismatch deletes temp file and errors
        let url_bad = serve_once_http(b"tampered bytes".to_vec());
        let asset_bad = ReleaseAssetInfo {
            name: "asset.zip".into(),
            download_url: url_bad,
            size: 14,
            sha256: Some("0".repeat(64)),
        };
        let dest2 = tmp.path().join("bad.zip");
        assert!(download_verified_asset_with_limit(&asset_bad, &dest2, None, 1024).is_err());
        assert!(!dest2.exists());

        // 5. Stream exceeding max_bytes aborts
        let big_payload = vec![0x41u8; 2048];
        let url_big = serve_once_http(big_payload.clone());
        let asset_big = ReleaseAssetInfo {
            name: "big.zip".into(),
            download_url: url_big,
            size: 10, // lied about declared size
            sha256: Some(sha256_hex(&big_payload)),
        };
        let dest3 = tmp.path().join("big.zip");
        assert!(download_verified_asset_with_limit(&asset_big, &dest3, None, 512).is_err());
        assert!(!dest3.exists());
    }

    #[test]
    fn zip_extraction_blocks_zip_slip_symlinks_bombs_and_strips_setuid() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Zip-slip entry rejected
        let slip_zip = tmp.path().join("slip.zip");
        {
            let f = File::create(&slip_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("../escape.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"evil").unwrap();
            zw.finish().unwrap();
        }
        assert!(extract_zip_safe(&slip_zip, &tmp.path().join("out_slip")).is_err());

        // 2. Symlink entry inside zip rejected
        let sym_zip = tmp.path().join("sym.zip");
        {
            let f = File::create(&sym_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.add_symlink("link", "/etc/passwd", SimpleFileOptions::default())
                .unwrap();
            zw.finish().unwrap();
        }
        assert!(inspect_zip_safe(&sym_zip).is_err());

        // 3. Zip-bomb size limit rejected
        let bomb_zip = tmp.path().join("bomb.zip");
        {
            let f = File::create(&bomb_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("big.bin", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(&vec![0u8; 4096]).unwrap();
            zw.finish().unwrap();
        }
        assert!(
            extract_zip_safe_with_limits(&bomb_zip, &tmp.path().join("out_bomb"), 16, 1024)
                .is_err()
        );

        // 4. Safe extraction strips setuid/setgid/world-write bits
        let mode_zip = tmp.path().join("mode.zip");
        {
            let f = File::create(&mode_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = SimpleFileOptions::default().unix_permissions(0o4777);
            zw.start_file("bin/tool", opts).unwrap();
            zw.write_all(b"#!/bin/sh\necho ok\n").unwrap();
            zw.finish().unwrap();
        }
        let out_mode = tmp.path().join("out_mode");
        extract_zip_safe(&mode_zip, &out_mode).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(out_mode.join("bin/tool")).unwrap();
            assert_eq!(meta.permissions().mode() & 0o7777, 0o0755);
        }
    }
}
