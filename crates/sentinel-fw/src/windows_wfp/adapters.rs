use super::{is_windows_virtual_iface, is_windows_vpn_tun_iface};
use anyhow::{Context, Result};
use std::io;
use std::ptr::{NonNull, addr_of, null_mut};
use std::slice;
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceNameToLuidW, FreeMibTable, GetIfTable2,
            GetIpForwardTable2, MIB_IF_ROW2, MIB_IF_TABLE2, MIB_IPFORWARD_ROW2,
            MIB_IPFORWARD_TABLE2,
        },
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::AF_UNSPEC,
};

struct MibTable<T>(NonNull<T>);

impl<T> Drop for MibTable<T> {
    fn drop(&mut self) {
        // SAFETY: IP Helper allocated this table on successful query.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

fn utf16_name(value: &[u16]) -> String {
    let end = value.iter().position(|&n| n == 0).unwrap_or(value.len());
    String::from_utf16_lossy(&value[..end])
}

#[derive(Clone, Debug)]
pub(super) struct Adapter {
    pub(super) luid: u64,
    pub(super) alias: String,
    interface_type: u32,
    up: bool,
    physical: bool,
    pub(super) vpn_tun: bool,
}

pub(super) fn adapters() -> Result<Vec<Adapter>> {
    let mut table: *mut MIB_IF_TABLE2 = null_mut();
    // SAFETY: The output pointer is writable and the table is owned on success.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe { GetIfTable2(&mut table) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32)).context("read interface table");
    }
    let table = MibTable(NonNull::new(table).context("GetIfTable2 returned a null table")?);
    let raw = table.0.as_ptr();
    // SAFETY: IP Helper returns NumEntries contiguous rows from the start of Table.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rows = unsafe {
        slice::from_raw_parts(
            addr_of!((*raw).Table).cast::<MIB_IF_ROW2>(),
            (*raw).NumEntries as usize,
        )
    };
    Ok(rows
        .iter()
        .map(|row| {
            let alias = utf16_name(&row.Alias);
            let desc = utf16_name(&row.Description);
            let up = row.OperStatus == IfOperStatusUp;
            Adapter {
                // SAFETY: Value is the u64 representation of every NET_LUID_LH.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                luid: unsafe { row.InterfaceLuid.Value },
                interface_type: row.Type,
                up,
                physical: !is_windows_virtual_iface(
                    row.Type,
                    row.InterfaceAndOperStatusFlags._bitfield & 1 != 0,
                    &alias,
                    &desc,
                ),
                vpn_tun: up && is_windows_vpn_tun_iface(&alias, &desc),
                alias,
            }
        })
        .collect())
}

pub(super) fn interface_luid(name: &str) -> Option<u64> {
    if name.contains('\0') {
        return None;
    }
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: The string is NUL-terminated and the LUID is writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) == 0
            || ConvertInterfaceNameToLuidW(wide.as_ptr(), &mut luid) == 0
        {
            Some(luid.Value)
        } else {
            None
        }
    }
}

pub(super) fn detect_primary_wan_interface(adapters: &[Adapter]) -> Option<(u64, String)> {
    let eligible = |adapter: &&Adapter| adapter.up && adapter.physical;
    let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
    // SAFETY: The result points to a table allocated by IP Helper on success.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if result == 0
        && let Some(table) = NonNull::new(table)
    {
        let table = MibTable(table);
        let raw = table.0.as_ptr();
        // SAFETY: IP Helper returns NumEntries contiguous rows from the start of Table.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rows = unsafe {
            slice::from_raw_parts(
                addr_of!((*raw).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*raw).NumEntries as usize,
            )
        };
        let best = rows
            .iter()
            .filter(|row| row.DestinationPrefix.PrefixLength == 0)
            .filter_map(|row| {
                // SAFETY: Value is the u64 representation of every NET_LUID_LH.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let luid = unsafe { row.InterfaceLuid.Value };
                adapters
                    .iter()
                    .filter(eligible)
                    .find(|adapter| adapter.luid == luid)
                    .map(|adapter| (row.Metric, adapter))
            })
            .min_by_key(|(metric, adapter)| (*metric, adapter.luid));
        if let Some((_, adapter)) = best {
            return Some((adapter.luid, adapter.alias.clone()));
        }
    }

    adapters
        .iter()
        .filter(eligible)
        .filter(|adapter| matches!(adapter.interface_type, 6 | 71))
        .min_by_key(|adapter| adapter.luid)
        .map(|adapter| (adapter.luid, adapter.alias.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_interface_table_queries() {
        let interfaces = adapters().unwrap();
        if let Some((luid, _)) = detect_primary_wan_interface(&interfaces) {
            assert_ne!(luid, 0);
        }
        let loopback = interfaces
            .iter()
            .find(|adapter| adapter.interface_type == 24)
            .expect("Windows loopback interface");
        assert_eq!(interface_luid(&loopback.alias), Some(loopback.luid));
    }
}
