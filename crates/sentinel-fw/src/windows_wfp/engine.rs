use super::policy::{LAYERS, NAME, PROVIDER, Policy, SUBLAYER, SUBLAYER_WEIGHT};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use std::io;
use std::ptr::{NonNull, null, null_mut};
use std::slice;
use windows_sys::Win32::{
    Foundation::{
        ERROR_INVALID_HANDLE, FWP_E_FILTER_NOT_FOUND, FWP_E_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
        FWP_E_SESSION_ABORTED, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
    },
    NetworkManagement::WindowsFilteringPlatform::*,
    System::Rpc::{
        RPC_C_AUTHN_DEFAULT, RPC_S_CALL_FAILED, RPC_S_CALL_FAILED_DNE, RPC_S_INVALID_BINDING,
        RPC_S_SERVER_UNAVAILABLE,
    },
};
use windows_sys::core::{GUID, HRESULT, PWSTR, w};

const SERVICE_NAME: &str = "ThroneSentinel";

pub(super) fn check(operation: &str, status: u32) -> Result<()> {
    if status == 0 {
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(status as i32))
        .with_context(|| format!("{operation} (0x{status:08x})"))
}

fn missing(status: u32, kind: HRESULT) -> bool {
    status as i32 == kind || status as i32 == FWP_E_NOT_FOUND
}

pub(super) fn guid_key(guid: GUID) -> u128 {
    (u128::from(guid.data1) << 96)
        | (u128::from(guid.data2) << 80)
        | (u128::from(guid.data3) << 64)
        | u128::from(u64::from_be_bytes(guid.data4))
}

fn referenced_guid(ptr: *const GUID) -> Option<u128> {
    // SAFETY: WFP returns either a null provider key or a pointer to a live GUID.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { ptr.as_ref().map(|key| guid_key(*key)) }
}

pub(super) struct FwpMemory<T>(pub(super) NonNull<T>);

impl<T> Drop for FwpMemory<T> {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr().cast();
        // SAFETY: Each WFP-owned result is freed once through the WFP API.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { FwpmFreeMemory0(&mut raw) };
    }
}

pub(super) struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: This engine is owned and was opened with FwpmEngineOpen0.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { FwpmEngineClose0(self.0) };
    }
}

type EnumNext<T> =
    unsafe extern "system" fn(HANDLE, HANDLE, u32, *mut *mut *mut T, *mut u32) -> u32;
type EnumClose = unsafe extern "system" fn(HANDLE, HANDLE) -> u32;

impl Engine {
    fn open() -> Result<Self> {
        let mut handle = null_mut();
        // SAFETY: A local engine with default RPC authentication needs only a writable handle.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        check("open WFP engine", unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT as u32,
                null(),
                null(),
                &mut handle,
            )
        })?;
        Ok(Self(handle))
    }

    pub(super) fn with<T>(mut op: impl FnMut(&Self) -> Result<T>) -> Result<T> {
        let mut run = || Self::open().and_then(|engine| op(&engine));
        let result = run();
        if result.as_ref().err().is_some_and(|error| {
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                .is_some_and(|code| {
                    let win32 = if code as u32 >> 16 == 0x8007 {
                        code & 0xffff
                    } else {
                        code
                    };
                    code == FWP_E_SESSION_ABORTED
                        || matches!(code as u32, 0x8001_0001..=0x8001_0122)
                        || win32 == ERROR_INVALID_HANDLE as i32
                        || matches!(
                            win32,
                            RPC_S_INVALID_BINDING
                                | RPC_S_SERVER_UNAVAILABLE
                                | RPC_S_CALL_FAILED
                                | RPC_S_CALL_FAILED_DNE
                        )
                })
        }) {
            return run();
        }
        result
    }

    fn transaction<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        // SAFETY: The engine is live and no transaction is currently open.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        check("begin WFP transaction", unsafe {
            FwpmTransactionBegin0(self.0, 0)
        })?;
        let result = action().and_then(|output| {
            // SAFETY: Commit the transaction on this same live engine.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            check("commit WFP transaction", unsafe {
                FwpmTransactionCommit0(self.0)
            })?;
            Ok(output)
        });
        if result.is_err() {
            // SAFETY: Abort incomplete work. Closing the engine also abandons an open transaction.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        result
    }

    fn enumerate<T>(
        &self,
        open: impl FnOnce(*mut HANDLE) -> u32,
        next: EnumNext<T>,
        close: EnumClose,
        mut visit: impl FnMut(&T),
    ) -> Result<()> {
        const BATCH: u32 = 128;
        let mut handle = null_mut();
        check("open WFP enumeration", open(&mut handle))?;
        let result = (|| {
            loop {
                let mut entries = null_mut();
                let mut count = 0;
                // SAFETY: The open/next/close callbacks are the same enumeration type; outputs
                // point to writable values and the engine and enumeration are live.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let status = unsafe { next(self.0, handle, BATCH, &mut entries, &mut count) };
                let entries = NonNull::new(entries).map(FwpMemory);
                check("read WFP enumeration", status)?;
                if count != 0 {
                    let entries = entries.context("WFP enumeration returned a null batch")?;
                    // SAFETY: The allocation contains count pointers which are valid until freed.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    let rows = unsafe { slice::from_raw_parts(entries.0.as_ptr(), count as usize) };
                    for &row in rows {
                        let row =
                            NonNull::new(row).context("WFP enumeration returned a null row")?;
                        // SAFETY: Each row returned by the enumeration is live during the callback.
                        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                        visit(unsafe { row.as_ref() });
                    }
                }
                if count < BATCH {
                    return Ok(());
                }
            }
        })();
        // SAFETY: This handle came from the corresponding WFP enumeration create function.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let status = unsafe { close(self.0, handle) };
        result.and_then(|()| check("close WFP enumeration", status))
    }

    fn filters(
        &self,
        layer: GUID,
        provider_only: bool,
        visit: impl FnMut(&FWPM_FILTER0),
    ) -> Result<()> {
        let mut provider = PROVIDER;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: if provider_only {
                &mut provider
            } else {
                null_mut()
            },
            layerKey: layer,
            enumType: FWP_FILTER_ENUM_FULLY_CONTAINED,
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
            actionMask: u32::MAX,
            ..Default::default()
        };
        self.enumerate(
            // SAFETY: The template and optional provider key are live through the create call.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            |handle| unsafe { FwpmFilterCreateEnumHandle0(self.0, &template, handle) },
            FwpmFilterEnum0,
            FwpmFilterDestroyEnumHandle0,
            visit,
        )
    }

    fn all_layers(&self) -> Result<Vec<GUID>> {
        let mut layers = Vec::new();
        self.enumerate(
            // SAFETY: The live engine and null template request all layers.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            |handle| unsafe { FwpmLayerCreateEnumHandle0(self.0, null(), handle) },
            FwpmLayerEnum0,
            FwpmLayerDestroyEnumHandle0,
            |layer| layers.push(layer.layerKey),
        )?;
        Ok(layers)
    }

    fn get_provider(&self) -> Result<Option<FwpMemory<FWPM_PROVIDER0>>> {
        let mut ptr = null_mut();
        // SAFETY: The provider key is live and the output pointer is writable.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let status = unsafe { FwpmProviderGetByKey0(self.0, &PROVIDER, &mut ptr) };
        if missing(status, FWP_E_PROVIDER_NOT_FOUND) {
            return Ok(None);
        }
        check("get sentinel WFP provider", status)?;
        let ptr = NonNull::new(ptr).context("FwpmProviderGetByKey0 returned a null provider")?;
        Ok(Some(FwpMemory(ptr)))
    }

    fn get_sublayer(&self) -> Result<Option<FwpMemory<FWPM_SUBLAYER0>>> {
        let mut ptr = null_mut();
        // SAFETY: The sublayer key is live and the output pointer is writable.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let status = unsafe { FwpmSubLayerGetByKey0(self.0, &SUBLAYER, &mut ptr) };
        if missing(status, FWP_E_SUBLAYER_NOT_FOUND) {
            return Ok(None);
        }
        check("get sentinel WFP sublayer", status)?;
        let ptr = NonNull::new(ptr).context("FwpmSubLayerGetByKey0 returned a null sublayer")?;
        Ok(Some(FwpMemory(ptr)))
    }

    fn registrations_match(&self) -> Result<bool> {
        let provider = self.get_provider()?;
        let sublayer = self.get_sublayer()?;
        let (Some(provider), Some(sublayer)) = (provider, sublayer) else {
            return Ok(false);
        };
        // SAFETY: Both records are allocated by WFP and owned by the local RAII values.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let (provider, sublayer) = unsafe { (provider.0.as_ref(), sublayer.0.as_ref()) };
        Ok(provider.flags == FWPM_PROVIDER_FLAG_PERSISTENT
            && display_name(provider.serviceName).eq_ignore_ascii_case(SERVICE_NAME)
            && sublayer.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
            && sublayer.weight == SUBLAYER_WEIGHT
            && referenced_guid(sublayer.providerKey) == Some(guid_key(PROVIDER)))
    }

    fn register(&self) -> Result<()> {
        let mut key = PROVIDER;
        let display = FWPM_DISPLAY_DATA0 {
            name: NAME,
            ..Default::default()
        };
        let provider = FWPM_PROVIDER0 {
            providerKey: key,
            displayData: display,
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            serviceName: w!("ThroneSentinel").cast_mut(),
            ..Default::default()
        };
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: display,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut key,
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        // SAFETY: Data and referenced fields are live and both records use default security.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            check(
                "register sentinel WFP provider",
                FwpmProviderAdd0(self.0, &provider, null_mut()),
            )?;
            check(
                "register sentinel WFP sublayer",
                FwpmSubLayerAdd0(self.0, &sublayer, null_mut()),
            )
        }
    }

    fn delete_filter(&self, key: GUID) -> Result<()> {
        // SAFETY: The engine is live and key is valid for this call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let status = unsafe { FwpmFilterDeleteByKey0(self.0, &key) };
        if missing(status, FWP_E_FILTER_NOT_FOUND) {
            return Ok(());
        }
        check("delete WFP filter", status)
    }

    fn delete_sublayer(&self, key: GUID) -> Result<()> {
        // SAFETY: The engine is live and key is valid for this call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let status = unsafe { FwpmSubLayerDeleteByKey0(self.0, &key) };
        if missing(status, FWP_E_SUBLAYER_NOT_FOUND) {
            return Ok(());
        }
        check("delete WFP sublayer", status)
    }

    fn delete_registrations(&self) -> Result<()> {
        self.delete_sublayer(SUBLAYER)?;
        // SAFETY: The provider key is valid and the engine is live.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let status = unsafe { FwpmProviderDeleteByKey0(self.0, &PROVIDER) };
        if missing(status, FWP_E_PROVIDER_NOT_FOUND) {
            return Ok(());
        }
        check("delete sentinel WFP provider", status)
    }

    fn sentinel_filter(filter: &FWPM_FILTER0) -> bool {
        guid_key(filter.subLayerKey) == guid_key(SUBLAYER)
            || referenced_guid(filter.providerKey) == Some(guid_key(PROVIDER))
    }

    fn sentinel_filter_keys(&self, desired: &Policy) -> Result<Vec<GUID>> {
        let provider_exists = self.get_provider()?.is_some();
        let sublayer_exists = self.get_sublayer()?.is_some();
        if !provider_exists && !sublayer_exists && desired.0.is_empty() {
            return Ok(Vec::new());
        }
        let mut keys = BTreeMap::new();
        for layer in self.all_layers()? {
            if provider_exists {
                self.filters(layer, true, |filter| {
                    keys.insert(guid_key(filter.filterKey), filter.filterKey);
                })?;
            }
            if sublayer_exists || !desired.0.is_empty() {
                self.filters(layer, false, |filter| {
                    let key = guid_key(filter.filterKey);
                    if guid_key(filter.subLayerKey) == guid_key(SUBLAYER)
                        || desired.0.contains_key(&key)
                    {
                        keys.insert(key, filter.filterKey);
                    }
                })?;
            }
        }
        Ok(keys.into_values().collect())
    }

    fn matches_policy(&self, desired: &mut Policy) -> Result<bool> {
        if !self.registrations_match()? {
            return Ok(false);
        }
        let mut matching = 0;
        let mut drift = false;
        for layer in LAYERS {
            self.filters(layer, false, |filter| {
                if Self::sentinel_filter(filter) {
                    if desired
                        .0
                        .get_mut(&guid_key(filter.filterKey))
                        .is_some_and(|want| want.matches(filter))
                    {
                        matching += 1;
                    } else {
                        drift = true;
                    }
                }
            })?;
        }
        if drift || matching != desired.0.len() {
            return Ok(false);
        }
        // Check the all-layer snapshot for any extra active filters outside our two ALE layers.
        self.enumerate(
            // SAFETY: Null enumeration template asks for the system-wide snapshot.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            |handle| unsafe { FwpmFilterCreateEnumHandle0(self.0, null(), handle) },
            FwpmFilterEnum0,
            FwpmFilterDestroyEnumHandle0,
            |filter| {
                if Self::sentinel_filter(filter)
                    && !LAYERS
                        .iter()
                        .any(|key| guid_key(*key) == guid_key(filter.layerKey))
                {
                    drift = true;
                }
            },
        )?;
        if drift {
            return Ok(false);
        }
        for layer in self.all_layers()? {
            if LAYERS.iter().any(|key| guid_key(*key) == guid_key(layer)) {
                continue;
            }
            self.filters(layer, true, |_| drift = true)?;
            if drift {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn reconcile(&self, desired: &mut Policy) -> Result<()> {
        if self.matches_policy(desired)? {
            return Ok(());
        }
        self.transaction(|| {
            for key in self.sentinel_filter_keys(desired)? {
                self.delete_filter(key)?;
            }
            if !self.registrations_match()? {
                self.delete_registrations()?;
                self.register()?;
            }
            for filter in desired.0.values_mut() {
                let key = guid_key(filter.key);
                let result = filter.with_raw(|raw| {
                    // SAFETY: All condition buffers pointed to by raw live through the call.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe { FwpmFilterAdd0(self.0, raw, null_mut(), null_mut()) }
                });
                check("add sentinel WFP filter", result)
                    .with_context(|| format!("filter {key:032x}"))?;
            }
            Ok(())
        })
    }

    pub(super) fn flush(&self) -> Result<()> {
        self.transaction(|| {
            for key in self.sentinel_filter_keys(&Policy::default())? {
                self.delete_filter(key)?;
            }
            self.delete_registrations()
        })
    }

    fn native_sublayers(&self) -> Result<Vec<GUID>> {
        let mut keys = Vec::new();
        self.enumerate(
            // SAFETY: The engine is live and a null template requests all sublayers.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            |handle| unsafe { FwpmSubLayerCreateEnumHandle0(self.0, null(), handle) },
            FwpmSubLayerEnum0,
            FwpmSubLayerDestroyEnumHandle0,
            |sublayer| {
                if guid_key(sublayer.subLayerKey) == guid_key(SUBLAYER)
                    || referenced_guid(sublayer.providerKey) == Some(guid_key(PROVIDER))
                {
                    return;
                }
                let name = display_name(sublayer.displayData.name);
                if is_native_sublayer(&name) {
                    keys.push(sublayer.subLayerKey);
                }
            },
        )?;
        Ok(keys)
    }

    pub(super) fn native_guard(&self) -> Result<bool> {
        Ok(!self.native_sublayers()?.is_empty())
    }

    pub(super) fn flush_native(&self) -> Result<()> {
        self.transaction(|| {
            let native = self.native_sublayers()?;
            if !native.is_empty() {
                for layer in self.all_layers()? {
                    let mut keys = Vec::new();
                    self.filters(layer, false, |filter| {
                        if native
                            .iter()
                            .any(|key| guid_key(*key) == guid_key(filter.subLayerKey))
                        {
                            keys.push(filter.filterKey);
                        }
                    })?;
                    for key in keys {
                        self.delete_filter(key)?;
                    }
                }
            }
            for key in native {
                self.delete_sublayer(key)?;
            }
            Ok(())
        })
    }

    pub(super) fn verify_flushed(&self) -> Result<()> {
        ensure!(
            self.get_provider()?.is_none()
                && self.get_sublayer()?.is_none()
                && self.sentinel_filter_keys(&Policy::default())?.is_empty()
                && !self.native_guard()?,
            "Windows firewall guard objects still exist"
        );
        Ok(())
    }
}

fn display_name(name: PWSTR) -> String {
    if name.is_null() {
        return String::new();
    }
    // SAFETY: WFP display names are NUL-terminated UTF-16 owned by the enumeration.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let len = (0..).take_while(|&n| *name.add(n) != 0).count();
        String::from_utf16_lossy(slice::from_raw_parts(name, len))
    }
}

fn is_native_sublayer(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    !name.contains("throne sentinel")
        && !name.contains("throne-sentinel")
        && ["throne", "nekoray", "nekobox", "sing-box", "singbox"]
            .iter()
            .any(|marker| name.contains(marker))
}
