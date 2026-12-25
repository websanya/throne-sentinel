use super::engine::{FwpMemory, guid_key};
use super::{
    FILE_ATTRIBUTE_REPARSE_POINT, THRONE_SENTINEL_PROVIDER_GUID, filter_guid, parse_ipv4_cidr,
    parse_ipv6_cidr, resolve_windows_throne_candidates,
};
use anyhow::{Context, Result};
use sentinel_core::FirewallConfig;
use std::collections::{BTreeMap, BTreeSet};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::ptr::{NonNull, null_mut, slice_from_raw_parts};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::core::{GUID, w};

pub(super) const PROVIDER: GUID = GUID::from_u128(0x3e35923b_7d79_52e6_b4e2_d964c1800b91);
pub(super) const SUBLAYER: GUID = GUID::from_u128(0x7b334c72_a5ca_5429_9b38_39579b878943);
pub(super) const SUBLAYER_WEIGHT: u16 = u16::MAX;
pub(super) const NAME: *mut u16 = w!("Throne Sentinel").cast_mut();
pub(super) const LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];

enum Value {
    Flags(u32),
    Protocol(u8),
    Port(GUID, u16),
    Interface(u64),
    V4(FWP_V4_ADDR_AND_MASK),
    V6(FWP_V6_ADDR_AND_MASK),
    App(Vec<u8>),
}

impl Value {
    fn cidr(text: &str) -> Option<(usize, Self)> {
        if let Some((addr, mask)) = parse_ipv4_cidr(text) {
            return Some((
                0,
                Self::V4(FWP_V4_ADDR_AND_MASK {
                    addr: addr & mask,
                    mask,
                }),
            ));
        }
        let (addr, prefix) = parse_ipv6_cidr(text)?;
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        let addr = (u128::from_be_bytes(addr) & mask).to_be_bytes();
        Some((
            1,
            Self::V6(FWP_V6_ADDR_AND_MASK {
                addr,
                prefixLength: prefix,
            }),
        ))
    }

    fn raw(&mut self, blob: &mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
        use FWP_CONDITION_VALUE0_0 as Raw;
        let (field, comparison, kind, value) = match self {
            Self::Flags(flags) => (
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_UINT32,
                Raw { uint32: *flags },
            ),
            Self::Protocol(protocol) => (
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                Raw { uint8: *protocol },
            ),
            Self::Port(field, port) => (*field, FWP_MATCH_EQUAL, FWP_UINT16, Raw { uint16: *port }),
            Self::Interface(luid) => (
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWP_MATCH_EQUAL,
                FWP_UINT64,
                Raw { uint64: luid },
            ),
            Self::V4(mask) => (
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_V4_ADDR_MASK,
                Raw { v4AddrMask: mask },
            ),
            Self::V6(mask) => (
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_V6_ADDR_MASK,
                Raw { v6AddrMask: mask },
            ),
            Self::App(data) => {
                *blob = FWP_BYTE_BLOB {
                    size: data.len() as u32,
                    data: data.as_mut_ptr(),
                };
                (
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_MATCH_EQUAL,
                    FWP_BYTE_BLOB_TYPE,
                    Raw { byteBlob: blob },
                )
            }
        };
        FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: comparison,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: kind,
                Anonymous: value,
            },
        }
    }

    fn matches(&mut self, existing: &FWPM_FILTER_CONDITION0) -> bool {
        let mut blob = FWP_BYTE_BLOB::default();
        let wanted = self.raw(&mut blob);
        let kind = wanted.conditionValue.r#type;
        if guid_key(wanted.fieldKey) != guid_key(existing.fieldKey)
            || wanted.matchType != existing.matchType
            || kind != existing.conditionValue.r#type
        {
            return false;
        }
        let (a, b) = (
            wanted.conditionValue.Anonymous,
            existing.conditionValue.Anonymous,
        );
        // SAFETY: Both union tags match and the WFP allocation and local backing data are live.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            match kind {
                FWP_UINT8 => a.uint8 == b.uint8,
                FWP_UINT16 => a.uint16 == b.uint16,
                FWP_UINT32 => a.uint32 == b.uint32,
                FWP_UINT64 => a.uint64.as_ref() == b.uint64.as_ref(),
                FWP_V4_ADDR_MASK => b.v4AddrMask.as_ref().is_some_and(|other| {
                    let wanted = &*a.v4AddrMask;
                    wanted.addr == other.addr && wanted.mask == other.mask
                }),
                FWP_V6_ADDR_MASK => b.v6AddrMask.as_ref().is_some_and(|other| {
                    let wanted = &*a.v6AddrMask;
                    wanted.addr == other.addr && wanted.prefixLength == other.prefixLength
                }),
                FWP_BYTE_BLOB_TYPE => b.byteBlob.as_ref().is_some_and(|other| {
                    let wanted = &*a.byteBlob;
                    wanted.size == other.size
                        && slice_from_raw_parts(wanted.data, wanted.size as usize).as_ref()
                            == slice_from_raw_parts(other.data, other.size as usize).as_ref()
                }),
                _ => false,
            }
        }
    }
}

pub(super) struct Filter {
    pub(super) key: GUID,
    layer: GUID,
    weight: u8,
    boot: bool,
    action: FWP_ACTION_TYPE,
    conditions: Vec<Value>,
}

fn filter_flags_match(expected: u32, actual: u32, boot: bool) -> bool {
    let mut runtime_flags = FWPM_FILTER_FLAG_INDEXED;
    if boot {
        // BFE disables boot-time filters when persistent policy takes over.
        runtime_flags |= FWPM_FILTER_FLAG_DISABLED;
    }
    expected == actual & !runtime_flags
}

impl Filter {
    fn flags(&self) -> u32 {
        if self.boot {
            FWPM_FILTER_FLAG_BOOTTIME
        } else {
            FWPM_FILTER_FLAG_PERSISTENT
        }
    }

    fn sublayer(&self) -> GUID {
        if self.boot {
            FWPM_SUBLAYER_UNIVERSAL
        } else {
            SUBLAYER
        }
    }

    pub(super) fn with_raw<T>(&mut self, call: impl FnOnce(&FWPM_FILTER0) -> T) -> T {
        let mut provider = PROVIDER;
        let mut blobs = vec![FWP_BYTE_BLOB::default(); self.conditions.len()];
        let mut conditions: Vec<_> = self
            .conditions
            .iter_mut()
            .zip(&mut blobs)
            .map(|(value, blob)| value.raw(blob))
            .collect();
        let count = conditions.len() as u32;
        let conditions_ptr = if count == 0 {
            null_mut()
        } else {
            conditions.as_mut_ptr()
        };
        call(&FWPM_FILTER0 {
            filterKey: self.key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: NAME,
                ..Default::default()
            },
            flags: self.flags(),
            providerKey: &mut provider,
            layerKey: self.layer,
            subLayerKey: self.sublayer(),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: self.weight },
            },
            numFilterConditions: count,
            filterCondition: conditions_ptr,
            action: FWPM_ACTION0 {
                r#type: self.action,
                ..Default::default()
            },
            ..Default::default()
        })
    }

    pub(super) fn matches(&mut self, actual: &FWPM_FILTER0) -> bool {
        if guid_key(self.layer) != guid_key(actual.layerKey)
            || guid_key(self.sublayer()) != guid_key(actual.subLayerKey)
            || !filter_flags_match(self.flags(), actual.flags, self.boot)
            || self.action != actual.action.r#type
            || actual.weight.r#type != FWP_UINT8
            || self.conditions.len() != actual.numFilterConditions as usize
        {
            return false;
        }
        // SAFETY: Weight tag was verified and WFP owns all pointers during enumeration.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if actual.weight.Anonymous.uint8 != self.weight
                || !actual
                    .providerKey
                    .as_ref()
                    .is_some_and(|key| guid_key(*key) == guid_key(PROVIDER))
            {
                return false;
            }
            if self.conditions.is_empty() {
                return true;
            }
            let Some(conditions) =
                slice_from_raw_parts(actual.filterCondition, self.conditions.len()).as_ref()
            else {
                return false;
            };
            self.conditions
                .iter_mut()
                .all(|wanted| conditions.iter().any(|existing| wanted.matches(existing)))
        }
    }
}

#[derive(Default)]
pub(super) struct Policy(pub(super) BTreeMap<u128, Filter>);

impl Policy {
    fn insert(
        &mut self,
        layer: usize,
        slot: &str,
        target: &str,
        weight: u8,
        action: FWP_ACTION_TYPE,
        conditions: Vec<Value>,
    ) {
        let layer_name = ["connect-v4", "connect-v6"][layer];
        let key = GUID::from_u128(u128::from_be_bytes(filter_guid(
            THRONE_SENTINEL_PROVIDER_GUID,
            slot,
            layer_name,
            target,
        )));
        self.0.insert(
            guid_key(key),
            Filter {
                key,
                layer: LAYERS[layer],
                weight,
                boot: slot.starts_with("boot-"),
                action,
                conditions,
            },
        );
    }

    fn permit_cidr(
        &mut self,
        slot: &str,
        text: &str,
        weight: u8,
        protocol: Option<u8>,
    ) -> Result<()> {
        let (layer, value) =
            Value::cidr(text).with_context(|| format!("invalid Windows firewall CIDR: {text}"))?;
        let mut conditions = vec![value];
        if let Some(protocol) = protocol {
            conditions.push(Value::Protocol(protocol));
        }
        self.insert(layer, slot, text, weight, FWP_ACTION_PERMIT, conditions);
        Ok(())
    }

    pub(super) fn build(
        cfg: &FirewallConfig,
        wan: Option<u64>,
        tun: &[u64],
        coexistence: &[u64],
        apps: &[(String, Vec<u8>)],
    ) -> Result<Self> {
        let mut policy = Self::default();
        for layer in 0..LAYERS.len() {
            for slot in ["loopback", "boot-loopback"] {
                policy.insert(
                    layer,
                    slot,
                    "",
                    15,
                    FWP_ACTION_PERMIT,
                    vec![Value::Flags(FWP_CONDITION_FLAG_IS_LOOPBACK)],
                );
            }
            let (local, remote) = [(68, 67), (546, 547)][layer];
            policy.insert(
                layer,
                "dhcp",
                "",
                15,
                FWP_ACTION_PERMIT,
                vec![
                    Value::Protocol(17),
                    Value::Port(FWPM_CONDITION_IP_LOCAL_PORT, local),
                    Value::Port(FWPM_CONDITION_IP_REMOTE_PORT, remote),
                ],
            );
            for (file, app) in apps {
                policy.insert(
                    layer,
                    "throne-app",
                    file,
                    14,
                    FWP_ACTION_PERMIT,
                    vec![Value::App(app.clone())],
                );
            }
            for (slot, interfaces) in [("tun", tun), ("coexistence", coexistence)] {
                for &luid in interfaces {
                    policy.insert(
                        layer,
                        slot,
                        &luid.to_string(),
                        13,
                        FWP_ACTION_PERMIT,
                        vec![Value::Interface(luid)],
                    );
                }
            }
            if cfg.block_dns_leaks {
                for protocol in [6, 17] {
                    for port in [53, 853] {
                        policy.insert(
                            layer,
                            "dns",
                            &format!("{protocol}/{port}"),
                            10,
                            FWP_ACTION_BLOCK,
                            vec![
                                Value::Protocol(protocol),
                                Value::Port(FWPM_CONDITION_IP_REMOTE_PORT, port),
                            ],
                        );
                    }
                }
            }
            if let Some(luid) = wan {
                policy.insert(
                    layer,
                    "wan",
                    &luid.to_string(),
                    2,
                    FWP_ACTION_BLOCK,
                    vec![Value::Interface(luid)],
                );
            }
            policy.insert(layer, "default", "", 1, FWP_ACTION_BLOCK, vec![]);
            policy.insert(layer, "boot-default", "", 0, FWP_ACTION_BLOCK, vec![]);
        }
        policy.permit_cidr("igmp", "224.0.0.0/4", 15, Some(2))?;
        for cidr in ["fe80::/10", "ff02::/16"] {
            policy.permit_cidr("icmpv6", cidr, 15, Some(58))?;
        }
        for cidr in &cfg.allow_cidrs {
            policy.permit_cidr("allow", cidr, 12, None)?;
        }
        for cidr in cfg.lan_v4.iter().chain(&cfg.lan_v6) {
            policy.permit_cidr("lan", cidr, 8, None)?;
        }
        Ok(policy)
    }
}

pub(super) fn app_ids(
    path: &str,
    sentinel_user: &str,
    warned: &mut BTreeSet<String>,
) -> Vec<(String, Vec<u8>)> {
    let mut apps = BTreeMap::new();
    let program_files = sentinel_core::config::windows_program_files_dir();
    let core_elevation_prefix = format!(
        "{}\\",
        program_files
            .join("Throne Core")
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase()
    );
    for candidate in resolve_windows_throne_candidates(path, sentinel_user) {
        let candidate_key = candidate.to_string_lossy().to_ascii_lowercase();
        let meta = match std::fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                if warned.insert(format!("meta:{candidate_key}")) {
                    eprintln!(
                        "[windows-wfp] skipping AppID candidate {}: metadata unavailable: {err}",
                        candidate.display()
                    );
                }
                continue;
            }
            Ok(meta) => meta,
        };
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            if warned.insert(format!("reparse:{candidate_key}")) {
                eprintln!(
                    "[windows-wfp] skipping reparse-point AppID candidate: {}",
                    candidate.display()
                );
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let mut ancestors_ok = true;
        for ancestor in candidate.ancestors() {
            let Ok(ancestor_meta) = std::fs::symlink_metadata(ancestor) else {
                if warned.insert(format!("anc-err:{candidate_key}")) {
                    eprintln!(
                        "[windows-wfp] skipping AppID candidate {}: ancestor metadata unavailable",
                        candidate.display()
                    );
                }
                ancestors_ok = false;
                break;
            };
            if ancestor_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                if warned.insert(format!("anc-reparse:{candidate_key}")) {
                    eprintln!(
                        "[windows-wfp] skipping AppID candidate {} behind a reparse-point ancestor",
                        candidate.display()
                    );
                }
                ancestors_ok = false;
                break;
            }
        }
        if !ancestors_ok {
            continue;
        }
        let _trust_guard = if candidate_key.starts_with(&core_elevation_prefix) {
            match sentinel_core::windows_trust::validate_config_path(&candidate) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    if warned.insert(format!("trust:{candidate_key}")) {
                        eprintln!(
                            "[windows-wfp] skipping untrusted CoreElevation AppID candidate {}: {err}",
                            candidate.display()
                        );
                    }
                    continue;
                }
            }
        } else {
            None
        };
        let Ok(full) = std::fs::canonicalize(&candidate) else {
            if warned.insert(format!("canon:{candidate_key}")) {
                eprintln!(
                    "[windows-wfp] skipping AppID candidate {}: canonicalize failed",
                    candidate.display()
                );
            }
            continue;
        };
        let wide: Vec<u16> = full.as_os_str().encode_wide().chain([0]).collect();
        let mut blob = null_mut();
        // SAFETY: Wide is NUL-terminated and the output pointer is writable.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let status = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob) };
        if status != 0 {
            if warned.insert(format!("wfp:{candidate_key}")) {
                eprintln!(
                    "[windows-wfp] skipping AppID candidate {}: WFP AppID lookup failed ({status})",
                    candidate.display()
                );
            }
            continue;
        }
        let Some(blob_ptr) = NonNull::new(blob) else {
            if warned.insert(format!("null-blob:{candidate_key}")) {
                eprintln!(
                    "[windows-wfp] skipping AppID candidate {}: WFP returned a null AppID blob",
                    candidate.display()
                );
            }
            continue;
        };
        let blob_guard = FwpMemory(blob_ptr);
        // SAFETY: WFP allocated the blob and its data on success; blob_guard owns and frees it.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let id = match unsafe {
            let blob_ref = blob_guard.0.as_ref();
            if blob_ref.size == 0 || blob_ref.data.is_null() {
                None
            } else {
                slice_from_raw_parts(blob_ref.data, blob_ref.size as usize)
                    .as_ref()
                    .map(|bytes| bytes.to_vec())
            }
        } {
            Some(id) => id,
            None => {
                if warned.insert(format!("empty-blob:{candidate_key}")) {
                    eprintln!(
                        "[windows-wfp] skipping AppID candidate {}: WFP returned an empty AppID",
                        candidate.display()
                    );
                }
                continue;
            }
        };
        apps.entry(full.to_string_lossy().to_ascii_lowercase())
            .or_insert(id);
    }
    apps.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_only_bfe_runtime_flags() {
        let persistent = FWPM_FILTER_FLAG_PERSISTENT;
        let boot = FWPM_FILTER_FLAG_BOOTTIME;
        let indexed = FWPM_FILTER_FLAG_INDEXED;
        let disabled = FWPM_FILTER_FLAG_DISABLED;

        assert!(filter_flags_match(persistent, persistent | indexed, false));
        assert!(!filter_flags_match(
            persistent,
            persistent | disabled,
            false
        ));
        assert!(filter_flags_match(boot, boot | disabled | indexed, true));
        assert!(!filter_flags_match(boot, persistent | indexed, true));
    }
}
