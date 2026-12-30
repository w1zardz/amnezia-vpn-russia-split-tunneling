use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_GEN_FAILURE, ERROR_INVALID_PARAMETER, ERROR_NO_DATA,
    ERROR_NOT_SUPPORTED, ERROR_SUCCESS, FALSE, GetHandleInformation, GetLastError, HANDLE,
    NO_ERROR, TRUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IF_TYPE_PROP_VIRTUAL, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MibAddInstance, MibParameterNotification,
    NotifyIpInterfaceChange, PIPINTERFACE_CHANGE_CALLBACK,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK,
    FWP_FILTER_ENUM_FULLY_CONTAINED, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_NONE_SET,
    FWP_MATCH_NOT_EQUAL, FWP_MATCH_RANGE, FWP_RANGE_TYPE, FWP_RANGE0, FWP_UINT8, FWP_UINT32,
    FWP_UINT64, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_NEXTHOP_INTERFACE, FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0,
    FWPM_FILTER_FLAG_DISABLED, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER_FLAG_PERSISTENT,
    FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER_FLAG_PERSISTENT,
    FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFilterGetById0,
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmProviderDeleteByKey0,
    FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0,
};
use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC, WSAEACCES};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, UuidCreate};
use windows_sys::Win32::System::Threading::{
    CreateEventW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    SetEvent, WaitForSingleObject,
};
use windows_sys::core::GUID;

use crate::error::{AppError, Result};
use crate::platform::common::{WatchWake, run_interface_watch, wait_for_interface_changes};
use crate::platform::windows::{
    delete_scheduled_task, ensure_elevated, from_wide, register_scheduled_task_xml,
    remove_install_dir_respecting_running_exe, replace_windows_executable, scheduled_task_exists,
    stop_scheduled_task, to_wide,
};
use crate::util::{atomic_write, strip_utf8_bom};

// Те же самые GUID провайдера и подслоя, что и в прежнем C++ Guard (для бесшовного управления).
const GUARD_PROVIDER: GUID = GUID {
    data1: 0xc853_785a,
    data2: 0xe129,
    data3: 0x44e1,
    data4: [0xa1, 0x3b, 0x52, 0x78, 0xf5, 0x53, 0x6d, 0x96],
};

const GUARD_SUBLAYER: GUID = GUID {
    data1: 0xb61f_bdb7,
    data2: 0xbb47,
    data3: 0x4684,
    data4: [0x81, 0xe2, 0x3c, 0x19, 0x86, 0xa1, 0x65, 0x42],
};

const GUARD_TASK_NAME: &str = "Amnezia-App-VPN-Guard";
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

fn wfp_check(code: u32, operation: &str) -> Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(AppError::Guard(format!(
            "{operation}: 0x{code:08x} ({code})"
        )))
    }
}

type SubscribeFn = unsafe extern "system" fn(
    u16,
    PIPINTERFACE_CHANGE_CALLBACK,
    *const c_void,
    u8,
    *mut HANDLE,
) -> u32;
type CancelFn = unsafe extern "system" fn(HANDLE) -> u32;

unsafe extern "system" fn on_interface_changed(
    context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if !context.is_null() {
        // SAFETY: context is the auto-reset event handle kept alive until CancelMibChangeNotify2 succeeds.
        unsafe { SetEvent(context as HANDLE) };
    }
}

struct InterfaceChangeWatch {
    event: HANDLE,
    notification: HANDLE,
    cancel: CancelFn,
}

impl InterfaceChangeWatch {
    fn new(enabled: bool, subscribe: SubscribeFn, cancel: CancelFn) -> Result<Self> {
        if !enabled {
            return Ok(Self {
                event: ptr::null_mut(),
                notification: ptr::null_mut(),
                cancel,
            });
        }
        // SAFETY: creates anonymous auto-reset event.
        let event = unsafe { CreateEventW(ptr::null(), FALSE, FALSE, ptr::null()) };
        if event.is_null() {
            return Err(AppError::Guard(format!(
                "Create interface notification event: {}",
                unsafe { GetLastError() }
            )));
        }
        let mut notification: HANDLE = ptr::null_mut();
        // SAFETY: event outlives callbacks via CancelMibChangeNotify2 in Drop.
        let rc = unsafe {
            subscribe(
                AF_UNSPEC,
                Some(on_interface_changed),
                event as *const c_void,
                0,
                &mut notification,
            )
        };
        if rc != NO_ERROR {
            eprintln!("Interface notifications unavailable: {rc}; using 30-second fallback");
            notification = ptr::null_mut();
        }
        Ok(Self {
            event,
            notification,
            cancel,
        })
    }

    fn wait(&self, fallback_ms: u32, quiet_ms: u32, maximum_ms: u32) -> Result<WatchWake> {
        let mut wait_error: Option<AppError> = None;
        let clock_origin = Instant::now();
        let wake = wait_for_interface_changes(
            |timeout| {
                if self.event.is_null() {
                    std::thread::sleep(Duration::from_millis(timeout as u64));
                    return false;
                }
                // SAFETY: self.event is valid for the lifetime of Self.
                let res = unsafe { WaitForSingleObject(self.event, timeout) };
                if res == WAIT_FAILED {
                    let err = unsafe { GetLastError() };
                    wait_error = Some(AppError::Guard(format!(
                        "Wait for interface notification: {err}"
                    )));
                    return false;
                }
                if res != WAIT_OBJECT_0 && res != WAIT_TIMEOUT {
                    wait_error = Some(AppError::Guard(
                        "Unexpected interface wait result".to_string(),
                    ));
                    return false;
                }
                res == WAIT_OBJECT_0
            },
            || clock_origin.elapsed().as_millis() as u64,
            fallback_ms,
            quiet_ms,
            maximum_ms,
        );
        if let Some(err) = wait_error {
            return Err(err);
        }
        Ok(wake)
    }
}

impl Drop for InterfaceChangeWatch {
    fn drop(&mut self) {
        if !self.notification.is_null() {
            // SAFETY: notification handle was returned by subscribe.
            let rc = unsafe { (self.cancel)(self.notification) };
            if rc != NO_ERROR {
                // Callback may still fire; intentionally retain event handle until process exit.
                eprintln!(
                    "Cannot cancel interface notifications: {rc}; event retained until process exit"
                );
                return;
            }
        }
        if !self.event.is_null() {
            // SAFETY: notifications are cancelled or were never registered.
            unsafe { CloseHandle(self.event) };
        }
    }
}

struct WfpEngine {
    handle: HANDLE,
}

impl WfpEngine {
    fn open(dynamic: bool) -> Result<Self> {
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.flags = if dynamic {
            FWPM_SESSION_FLAG_DYNAMIC
        } else {
            0
        };
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: valid session struct and out-pointer.
        let rc = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        };
        wfp_check(rc, "Open WFP")?;
        Ok(Self { handle })
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { FwpmEngineClose0(self.handle) };
        }
    }
}

struct WfpTransaction {
    engine: HANDLE,
    committed: bool,
}

impl WfpTransaction {
    fn begin(engine: HANDLE) -> Result<Self> {
        let rc = unsafe { FwpmTransactionBegin0(engine, 0) };
        wfp_check(rc, "Begin policy transaction")?;
        Ok(Self {
            engine,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<()> {
        let rc = unsafe { FwpmTransactionCommit0(self.engine) };
        wfp_check(rc, "Commit policy transaction")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for WfpTransaction {
    fn drop(&mut self) {
        if !self.committed {
            unsafe { FwpmTransactionAbort0(self.engine) };
        }
    }
}

#[derive(Debug, Clone)]
pub struct GuardConfig {
    pub adapter: String,
    pub programs: BTreeSet<String>,
}

fn lower_device_path(path: &str) -> String {
    path.to_lowercase()
}

fn identity_path(path: &str) -> Result<String> {
    let low = lower_device_path(path);
    if low.starts_with("\\device\\") {
        return Ok(low);
    }
    let wide = to_wide(path);
    let mut app_blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
    let rc = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut app_blob) };
    wfp_check(rc, "Resolve protected executable identity")?;
    if app_blob.is_null() {
        return Err(AppError::Guard(
            "FwpmGetAppIdFromFileName0 returned null blob".to_string(),
        ));
    }
    // SAFETY: app_blob points to FWP_BYTE_BLOB allocated by WFP containing UTF-16LE bytes.
    let result = unsafe {
        let blob = &*app_blob;
        let u16_len = (blob.size as usize) / 2;
        let slice = std::slice::from_raw_parts(blob.data.cast::<u16>(), u16_len);
        let mut s = String::from_utf16_lossy(slice);
        while s.ends_with('\0') {
            s.pop();
        }
        FwpmFreeMemory0((&mut app_blob as *mut *mut FWP_BYTE_BLOB).cast());
        s
    };
    Ok(lower_device_path(&result))
}

fn native_prefix(path: &str) -> Result<String> {
    let low = lower_device_path(path);
    if low.starts_with("\\device\\") {
        return Ok(low);
    }
    let chars: Vec<char> = path.chars().collect();
    if chars.len() < 4 || !chars[0].is_ascii_alphabetic() || chars[1] != ':' || chars[2] != '\\' {
        return Err(AppError::Guard(
            "Protected prefixes must use an absolute local drive path".to_string(),
        ));
    }
    if path.contains("..") || path.contains('*') {
        return Err(AppError::Guard("Invalid protected path prefix".to_string()));
    }
    let drive = &path[..2];
    let drive_w = to_wide(drive);
    let mut device_buf = vec![0u16; 32768];
    let len = unsafe { QueryDosDeviceW(drive_w.as_ptr(), device_buf.as_mut_ptr(), 32768) };
    if len == 0 {
        return Err(AppError::Guard(format!(
            "Resolve protected volume: {}",
            unsafe { GetLastError() }
        )));
    }
    let dev_str = from_wide(&device_buf);
    Ok(lower_device_path(&format!("{dev_str}{}", &path[2..])))
}

pub fn read_guard_config(path: &Path) -> Result<GuardConfig> {
    let raw = fs::read_to_string(path)
        .map_err(|_| AppError::Guard("Cannot read guard configuration".to_string()))?;
    let mut adapter = String::new();
    let mut programs = BTreeSet::new();
    for raw_line in strip_utf8_bom(&raw).lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let bytes = line.as_bytes();
        if bytes.len() < 3 || bytes[1] != b'|' {
            return Err(AppError::Guard(
                "Invalid guard configuration record".to_string(),
            ));
        }
        let val = &line[2..];
        match bytes[0] {
            b'A' => adapter = val.to_string(),
            b'P' | b'N' => {
                programs.insert(identity_path(val)?);
            }
            b'D' => {
                programs.insert(format!("prefix:{}", native_prefix(val)?));
            }
            _ => {
                return Err(AppError::Guard(
                    "Unknown guard configuration record".to_string(),
                ));
            }
        }
    }
    if adapter.is_empty() || programs.is_empty() {
        return Err(AppError::Guard(
            "Incomplete guard configuration".to_string(),
        ));
    }
    if programs.len() > 512 {
        return Err(AppError::Guard(
            "Protected program scope is unexpectedly large".to_string(),
        ));
    }
    Ok(GuardConfig { adapter, programs })
}

fn find_vpn_luid(alias: &str) -> Result<u64> {
    let mut buf_len: u32 = 32_768;
    let mut buffer = vec![0u8; buf_len as usize];
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut rc;
    for attempt in 0..3 {
        rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_len,
            )
        };
        if rc != ERROR_BUFFER_OVERFLOW || attempt == 2 {
            if rc == ERROR_NO_DATA {
                return Ok(0);
            }
            wfp_check(rc, "Read network interfaces")?;
            break;
        }
        buffer.resize(buf_len as usize, 0);
    }

    let mut found_luid: u64 = 0;
    let mut cur = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        // SAFETY: cur points inside buffer populated by GetAdaptersAddresses.
        let adapter = unsafe { &*cur };
        if adapter.OperStatus == IfOperStatusUp && !adapter.FriendlyName.is_null() {
            let friendly = unsafe { wide_ptr_to_string(adapter.FriendlyName) };
            if friendly == alias {
                let desc = if adapter.Description.is_null() {
                    String::new()
                } else {
                    unsafe { wide_ptr_to_string(adapter.Description) }
                };
                if adapter.IfType != IF_TYPE_PROP_VIRTUAL || !desc.contains("WireGuard") {
                    return Err(AppError::Guard(
                        "The selected interface is not an Amnezia WireGuard tunnel".to_string(),
                    ));
                }
                if found_luid != 0 {
                    return Err(AppError::Guard(
                        "Multiple VPN interfaces have the same alias".to_string(),
                    ));
                }
                found_luid = unsafe { adapter.Luid.Value };
            }
        }
        cur = adapter.Next;
    }
    Ok(found_luid)
}

unsafe fn wide_ptr_to_string(ptr_w: *const u16) -> String {
    if ptr_w.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while unsafe { *ptr_w.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr_w, len) };
    String::from_utf16_lossy(slice)
}

fn ensure_provider_and_sublayer(engine: HANDLE) -> Result<()> {
    let mut name_w = to_wide("Amnezia App VPN Guard");
    let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
    provider.providerKey = GUARD_PROVIDER;
    provider.displayData.name = name_w.as_mut_ptr();
    provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    let rc = unsafe { FwpmProviderAdd0(engine, &provider, ptr::null_mut()) };
    if rc != FWP_E_ALREADY_EXISTS {
        wfp_check(rc, "Create guard provider")?;
    }

    let mut provider_key = GUARD_PROVIDER;
    let mut layer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
    layer.subLayerKey = GUARD_SUBLAYER;
    layer.providerKey = &mut provider_key;
    layer.displayData.name = name_w.as_mut_ptr();
    layer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    layer.weight = 0xffff;
    let rc2 = unsafe { FwpmSubLayerAdd0(engine, &layer, ptr::null_mut()) };
    if rc2 != FWP_E_ALREADY_EXISTS {
        wfp_check(rc2, "Create guard sublayer")?;
    }
    Ok(())
}

fn enumerate_own_filters(engine: HANDLE) -> Result<Vec<u64>> {
    let mut result = Vec::new();
    let mut provider_key = GUARD_PROVIDER;
    for layer_key in [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    ] {
        let mut tmpl: FWPM_FILTER_ENUM_TEMPLATE0 = unsafe { std::mem::zeroed() };
        tmpl.providerKey = &mut provider_key;
        tmpl.layerKey = layer_key;
        tmpl.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
        tmpl.actionMask = 0xffff_ffff;

        let mut cursor: HANDLE = ptr::null_mut();
        wfp_check(
            unsafe { FwpmFilterCreateEnumHandle0(engine, &tmpl, &mut cursor) },
            "List guard filters",
        )?;

        let enum_res = (|| -> Result<()> {
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
                let mut count: u32 = 0;
                wfp_check(
                    unsafe { FwpmFilterEnum0(engine, cursor, 128, &mut entries, &mut count) },
                    "Read guard filters",
                )?;
                if !entries.is_null() {
                    for i in 0..(count as usize) {
                        let f_ptr = unsafe { *entries.add(i) };
                        if !f_ptr.is_null() {
                            result.push(unsafe { (*f_ptr).filterId });
                        }
                    }
                    unsafe {
                        FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast());
                    }
                }
                if count < 128 {
                    break;
                }
            }
            Ok(())
        })();

        unsafe { FwpmFilterDestroyEnumHandle0(engine, cursor) };
        enum_res?;
    }
    Ok(result)
}

fn add_block_filter(
    engine: HANDLE,
    path_spec: &str,
    layer: GUID,
    allowed_luid: u64,
    sublayer: GUID,
    persistent: bool,
) -> Result<u64> {
    let (is_prefix, identity) = if let Some(rest) = path_spec.strip_prefix("prefix:") {
        (true, rest.to_string())
    } else {
        (false, identity_path(path_spec)?)
    };

    // Обе границы включают завершающий NUL u16.
    let mut low_w: Vec<u16> = identity.encode_utf16().collect();
    let mut high_w = low_w.clone();
    low_w.push(0);
    high_w.push(0xffff);
    high_w.push(0);

    let mut low_blob = FWP_BYTE_BLOB {
        size: (low_w.len() * 2) as u32,
        data: low_w.as_mut_ptr().cast::<u8>(),
    };
    let mut high_blob = FWP_BYTE_BLOB {
        size: (high_w.len() * 2) as u32,
        data: high_w.as_mut_ptr().cast::<u8>(),
    };

    let mut range: FWP_RANGE0 = unsafe { std::mem::zeroed() };
    range.valueLow.r#type = FWP_BYTE_BLOB_TYPE;
    range.valueLow.Anonymous.byteBlob = &mut low_blob;
    range.valueHigh.r#type = FWP_BYTE_BLOB_TYPE;
    range.valueHigh.Anonymous.byteBlob = &mut high_blob;

    let mut luid_box = allowed_luid;
    let mut conditions: [FWPM_FILTER_CONDITION0; 3] = unsafe { std::mem::zeroed() };

    conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    if is_prefix {
        conditions[0].matchType = FWP_MATCH_RANGE;
        conditions[0].conditionValue.r#type = FWP_RANGE_TYPE;
        conditions[0].conditionValue.Anonymous.rangeValue = &mut range;
    } else {
        conditions[0].matchType = FWP_MATCH_EQUAL;
        conditions[0].conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
        conditions[0].conditionValue.Anonymous.byteBlob = &mut low_blob;
    }

    conditions[1].fieldKey = FWPM_CONDITION_FLAGS;
    conditions[1].matchType = FWP_MATCH_FLAGS_NONE_SET;
    conditions[1].conditionValue.r#type = FWP_UINT32;
    conditions[1].conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

    conditions[2].fieldKey = FWPM_CONDITION_IP_NEXTHOP_INTERFACE;
    conditions[2].matchType = FWP_MATCH_NOT_EQUAL;
    conditions[2].conditionValue.r#type = FWP_UINT64;
    conditions[2].conditionValue.Anonymous.uint64 = &mut luid_box;

    let mut filter_name_w = to_wide("VPN only: block other outbound interfaces");
    let mut desc_w = to_wide(path_spec);
    let mut provider_key = GUARD_PROVIDER;

    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    wfp_check(
        unsafe { UuidCreate(&mut filter.filterKey) } as u32,
        "Create filter key",
    )?;
    filter.displayData.name = filter_name_w.as_mut_ptr();
    filter.displayData.description = desc_w.as_mut_ptr();
    filter.layerKey = layer;
    filter.subLayerKey = sublayer;
    filter.action.r#type = FWP_ACTION_BLOCK;
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = 15;
    filter.numFilterConditions = if allowed_luid != 0 { 3 } else { 2 };
    filter.filterCondition = conditions.as_mut_ptr();
    if persistent {
        filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
        filter.providerKey = &mut provider_key;
    }

    let mut filter_id: u64 = 0;
    wfp_check(
        unsafe { FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut filter_id) },
        "Add outbound block filter",
    )?;
    Ok(filter_id)
}

fn apply_guard_policy(engine: HANDLE, paths: &BTreeSet<String>, luid: u64) -> Result<()> {
    if paths.is_empty() {
        return Err(AppError::Guard(
            "Refusing to replace protection with an empty program list".to_string(),
        ));
    }
    let tx = WfpTransaction::begin(engine)?;
    ensure_provider_and_sublayer(engine)?;
    let previous = enumerate_own_filters(engine)?;
    for path in paths {
        add_block_filter(
            engine,
            path,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            luid,
            GUARD_SUBLAYER,
            true,
        )?;
        add_block_filter(
            engine,
            path,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            luid,
            GUARD_SUBLAYER,
            true,
        )?;
    }
    for id in previous {
        wfp_check(
            unsafe { FwpmFilterDeleteById0(engine, id) },
            "Replace old guard filter",
        )?;
    }
    tx.commit()?;
    if enumerate_own_filters(engine)?.len() != paths.len() * 2 {
        return Err(AppError::Guard(
            "Guard filter read-back count mismatch".to_string(),
        ));
    }
    Ok(())
}

pub fn run_guard_remove() -> Result<()> {
    let engine = WfpEngine::open(false)?;
    let tx = WfpTransaction::begin(engine.handle)?;
    for id in enumerate_own_filters(engine.handle)? {
        wfp_check(
            unsafe { FwpmFilterDeleteById0(engine.handle, id) },
            "Remove guard filter",
        )?;
    }
    let rc_sub = unsafe { FwpmSubLayerDeleteByKey0(engine.handle, &GUARD_SUBLAYER) };
    if rc_sub != FWP_E_SUBLAYER_NOT_FOUND {
        wfp_check(rc_sub, "Remove guard sublayer")?;
    }
    let rc_prov = unsafe { FwpmProviderDeleteByKey0(engine.handle, &GUARD_PROVIDER) };
    if rc_prov != FWP_E_PROVIDER_NOT_FOUND {
        wfp_check(rc_prov, "Remove guard provider")?;
    }
    tx.commit()?;
    println!("App guard policy removed");
    Ok(())
}

pub fn run_guard_status() -> Result<()> {
    let engine = WfpEngine::open(false)?;
    let filters = enumerate_own_filters(engine.handle)?;
    let prog_files =
        std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string());
    let installed_cfg_path = Path::new(&prog_files)
        .join("AmneziaAppVpnGuard")
        .join("config.json");
    if filters.is_empty() && installed_cfg_path.is_file() {
        if let Ok(cfg) = read_guard_config(&installed_cfg_path) {
            if !cfg.programs.is_empty() {
                return Err(AppError::Guard(
                    "App guard filters missing while config.json has protected programs"
                        .to_string(),
                ));
            }
        }
    }
    let mut persistent = 0usize;
    let mut disabled = 0usize;
    for id in &filters {
        let mut f_ptr: *mut FWPM_FILTER0 = ptr::null_mut();
        wfp_check(
            unsafe { FwpmFilterGetById0(engine.handle, *id, &mut f_ptr) },
            "Inspect installed guard filter",
        )?;
        if !f_ptr.is_null() {
            let flags = unsafe { (*f_ptr).flags };
            if (flags & FWPM_FILTER_FLAG_PERSISTENT) != 0 {
                persistent += 1;
            }
            if (flags & FWPM_FILTER_FLAG_DISABLED) != 0 {
                disabled += 1;
            }
            unsafe {
                FwpmFreeMemory0((&mut f_ptr as *mut *mut FWPM_FILTER0).cast());
            }
        }
    }
    println!(
        "App guard filters: {}; persistent: {persistent}; disabled: {disabled}",
        filters.len()
    );
    if disabled > 0 || persistent != filters.len() {
        return Err(AppError::Guard(
            "Guard filter persistence/activation check failed".to_string(),
        ));
    }
    Ok(())
}

pub fn run_guard_validate_config(config_path: &Path) -> Result<()> {
    let cfg = read_guard_config(config_path)?;
    println!(
        "Valid configuration: {} program/path scopes",
        cfg.programs.len()
    );
    Ok(())
}

pub fn run_guard_apply(config_path: &Path, continuous: bool) -> Result<()> {
    let cfg = read_guard_config(config_path)?;
    let engine = WfpEngine::open(false)?;
    let watcher =
        InterfaceChangeWatch::new(continuous, NotifyIpInterfaceChange, CancelMibChangeNotify2)?;
    let mut last_luid = u64::MAX;

    run_interface_watch(
        continuous,
        || {
            let luid = find_vpn_luid(&cfg.adapter)?;
            if luid != last_luid {
                if let Err(err) = apply_guard_policy(engine.handle, &cfg.programs, luid) {
                    let cur_cnt = enumerate_own_filters(engine.handle)
                        .map(|v| v.len())
                        .unwrap_or(0);
                    eprintln!("{err}; active persistent filters in WFP: {cur_cnt}");
                    return Err(err);
                }
                last_luid = luid;
                println!(
                    "Guard active: {} program/path scopes, IPv4+IPv6, VPN interface {}",
                    cfg.programs.len(),
                    if luid != 0 {
                        "available"
                    } else {
                        "absent; applications blocked"
                    }
                );
            }
            Ok(())
        },
        || {
            watcher.wait(30_000, 75, 250)?;
            Ok(())
        },
    )
}

fn connect_probe_raw_os_error(ipv6: bool) -> i32 {
    let (domain, target) = if ipv6 {
        (
            Domain::IPV6,
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
                443,
                0,
                0,
            )),
        )
    } else {
        (
            Domain::IPV4,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443)),
        )
    };
    let sock = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
        Ok(s) => s,
        Err(e) => return e.raw_os_error().unwrap_or(-1),
    };
    match sock.connect_timeout(&target.into(), Duration::from_secs(5)) {
        Ok(()) => 0,
        Err(e) => e.raw_os_error().unwrap_or(-1),
    }
}

pub fn run_guard_assert_denied() -> Result<()> {
    let v4 = connect_probe_raw_os_error(false);
    let v6 = connect_probe_raw_os_error(true);
    if v4 == WSAEACCES && v6 == WSAEACCES {
        Ok(())
    } else {
        Err(AppError::Guard(format!(
            "Expected WSAEACCES (10013), got IPv4={v4}, IPv6={v6}"
        )))
    }
}

pub fn run_guard_probe(adapter: &str) -> Result<()> {
    let luid = find_vpn_luid(adapter)?;
    if luid == 0 {
        return Err(AppError::Guard(
            "Probe requires a connected VPN interface".to_string(),
        ));
    }
    if connect_probe_raw_os_error(false) != 0 {
        return Err(AppError::Guard(
            "Baseline VPN TCP probe did not connect".to_string(),
        ));
    }

    let engine = WfpEngine::open(true)?;
    let mut sublayer_key: GUID = unsafe { std::mem::zeroed() };
    wfp_check(
        unsafe { UuidCreate(&mut sublayer_key) } as u32,
        "Create probe sublayer key",
    )?;
    let mut name_w = to_wide("Temporary VPN guard verification");
    let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
    sublayer.subLayerKey = sublayer_key;
    sublayer.displayData.name = name_w.as_mut_ptr();
    sublayer.weight = 0xffff;
    wfp_check(
        unsafe { FwpmSubLayerAdd0(engine.handle, &sublayer, ptr::null_mut()) },
        "Create temporary probe sublayer",
    )?;

    let exe_path = std::env::current_exe()?;
    let exe_str = exe_path.to_string_lossy().to_string();
    let mut v4 = add_block_filter(
        engine.handle,
        &exe_str,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        0,
        sublayer_key,
        false,
    )?;
    let mut v6 = add_block_filter(
        engine.handle,
        &exe_str,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        0,
        sublayer_key,
        false,
    )?;

    let err4 = connect_probe_raw_os_error(false);
    let err6 = connect_probe_raw_os_error(true);
    if err4 != WSAEACCES || err6 != WSAEACCES {
        return Err(AppError::Guard(format!(
            "No-VPN probe must be denied by Windows: IPv4={err4}, IPv6={err6}"
        )));
    }
    println!("PASS: simulated absent VPN blocks IPv4 and IPv6 (WSAEACCES)");

    let dir_str = exe_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_string_lossy()
        .trim_end_matches('\\')
        .to_string();

    {
        let tx = WfpTransaction::begin(engine.handle)?;
        wfp_check(
            unsafe { FwpmFilterDeleteById0(engine.handle, v4) },
            "Replace probe IPv4 filter",
        )?;
        wfp_check(
            unsafe { FwpmFilterDeleteById0(engine.handle, v6) },
            "Replace probe IPv6 filter",
        )?;
        let unrelated = format!(
            "prefix:{}",
            native_prefix(&format!("{dir_str}-unrelated\\"))?
        );
        v4 = add_block_filter(
            engine.handle,
            &unrelated,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            0,
            sublayer_key,
            false,
        )?;
        v6 = add_block_filter(
            engine.handle,
            &unrelated,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            0,
            sublayer_key,
            false,
        )?;
        tx.commit()?;
    }
    if connect_probe_raw_os_error(false) != 0 {
        return Err(AppError::Guard(
            "Directory prefix affected an unrelated sibling path".to_string(),
        ));
    }

    let dir_prefix = format!("prefix:{}", native_prefix(&format!("{dir_str}\\"))?);
    {
        let tx = WfpTransaction::begin(engine.handle)?;
        wfp_check(
            unsafe { FwpmFilterDeleteById0(engine.handle, v4) },
            "Replace prefix probe IPv4 filter",
        )?;
        wfp_check(
            unsafe { FwpmFilterDeleteById0(engine.handle, v6) },
            "Replace prefix probe IPv6 filter",
        )?;
        v4 = add_block_filter(
            engine.handle,
            &dir_prefix,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            0,
            sublayer_key,
            false,
        )?;
        v6 = add_block_filter(
            engine.handle,
            &dir_prefix,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            0,
            sublayer_key,
            false,
        )?;
        tx.commit()?;
    }
    if connect_probe_raw_os_error(false) != WSAEACCES
        || connect_probe_raw_os_error(true) != WSAEACCES
    {
        return Err(AppError::Guard(
            "Directory prefix did not block the executable in IPv4/IPv6".to_string(),
        ));
    }
    println!(
        "PASS: directory-prefix policy blocks contained executable, preserves unrelated sibling path"
    );

    struct ProbeDirCleanup {
        exe: PathBuf,
        dir: PathBuf,
    }
    impl Drop for ProbeDirCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.exe);
            let _ = fs::remove_dir(&self.dir);
        }
    }

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let future_dir = PathBuf::from(&dir_str).join(format!(
        "future-version-probe-{}-{nonce}",
        std::process::id()
    ));
    let future_exe = future_dir.join("renamed-client.exe");
    let _probe_cleanup = ProbeDirCleanup {
        exe: future_exe.clone(),
        dir: future_dir.clone(),
    };
    fs::create_dir_all(&future_dir)?;
    fs::copy(&exe_path, &future_exe)?;
    let child_status = Command::new(&future_exe)
        .args(["guard", "assert-denied"])
        .status();
    drop(_probe_cleanup);
    if !child_status.is_ok_and(|s| s.success()) {
        return Err(AppError::Guard(
            "A newly created executable was not immediately blocked".to_string(),
        ));
    }
    println!(
        "PASS: new renamed executable is blocked on its first IPv4/IPv6 attempt without a policy refresh"
    );

    {
        let tx = WfpTransaction::begin(engine.handle)?;
        wfp_check(
            unsafe { FwpmFilterDeleteById0(engine.handle, v4) },
            "Replace VPN prefix IPv4 filter",
        )?;
        wfp_check(
            unsafe { FwpmFilterDeleteById0(engine.handle, v6) },
            "Replace VPN prefix IPv6 filter",
        )?;
        add_block_filter(
            engine.handle,
            &dir_prefix,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            luid,
            sublayer_key,
            false,
        )?;
        add_block_filter(
            engine.handle,
            &dir_prefix,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            luid,
            sublayer_key,
            false,
        )?;
        tx.commit()?;
    }
    if connect_probe_raw_os_error(false) != 0 {
        return Err(AppError::Guard(
            "VPN interface was not usable under the guard".to_string(),
        ));
    }
    println!("PASS: VPN IPv4 connection succeeds with interface restriction");
    Ok(())
}

// --- Self-test for interface notifications (no WFP / no interface changes) ---

static TEST_CB: AtomicUsize = AtomicUsize::new(0);
static TEST_EVENT: AtomicUsize = AtomicUsize::new(0);
static TEST_SUB_RES: AtomicU32 = AtomicU32::new(NO_ERROR);
static TEST_CANCEL_RES: AtomicU32 = AtomicU32::new(NO_ERROR);
static TEST_CANCELLATIONS: AtomicUsize = AtomicUsize::new(0);
static TEST_ALIVE_DURING_CANCEL: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn fake_subscribe(
    family: u16,
    action: PIPINTERFACE_CHANGE_CALLBACK,
    context: *const c_void,
    initial: u8,
    handle: *mut HANDLE,
) -> u32 {
    if family != AF_UNSPEC || initial != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    let fn_ptr = action.map(|f| f as usize).unwrap_or(0);
    TEST_CB.store(fn_ptr, Ordering::SeqCst);
    TEST_EVENT.store(context as usize, Ordering::SeqCst);
    let res = TEST_SUB_RES.load(Ordering::SeqCst);
    unsafe {
        *handle = if res == NO_ERROR {
            1usize as HANDLE
        } else {
            ptr::null_mut()
        };
    }
    res
}

unsafe extern "system" fn fake_cancel(_handle: HANDLE) -> u32 {
    TEST_CANCELLATIONS.fetch_add(1, Ordering::SeqCst);
    let fn_addr = TEST_CB.load(Ordering::SeqCst);
    let ev = TEST_EVENT.load(Ordering::SeqCst) as HANDLE;
    if fn_addr != 0 {
        let cb: unsafe extern "system" fn(
            *const c_void,
            *const MIB_IPINTERFACE_ROW,
            MIB_NOTIFICATION_TYPE,
        ) = unsafe { std::mem::transmute(fn_addr) };
        unsafe { cb(ev as *const c_void, ptr::null(), MibParameterNotification) };
    }
    let alive = unsafe { WaitForSingleObject(ev, 0) } == WAIT_OBJECT_0;
    TEST_ALIVE_DURING_CANCEL.store(alive, Ordering::SeqCst);
    TEST_CANCEL_RES.load(Ordering::SeqCst)
}

static SYS_SUB_RES: AtomicU32 = AtomicU32::new(1);
static SYS_CANCEL_RES: AtomicU32 = AtomicU32::new(1);

unsafe extern "system" fn real_initial_subscribe(
    family: u16,
    action: PIPINTERFACE_CHANGE_CALLBACK,
    context: *const c_void,
    _initial: u8,
    handle: *mut HANDLE,
) -> u32 {
    let rc = unsafe { NotifyIpInterfaceChange(family, action, context, TRUE as u8, handle) };
    SYS_SUB_RES.store(rc, Ordering::SeqCst);
    rc
}

unsafe extern "system" fn real_initial_cancel(handle: HANDLE) -> u32 {
    let rc = unsafe { CancelMibChangeNotify2(handle) };
    SYS_CANCEL_RES.store(rc, Ordering::SeqCst);
    rc
}

pub fn run_guard_self_test_watch() -> Result<()> {
    let req = |cond: bool, msg: &str| -> Result<()> {
        if cond {
            Ok(())
        } else {
            Err(AppError::Guard(msg.to_string()))
        }
    };

    // Synthetic timeline checks
    let now = Cell::new(0u64);
    let mut waits = Vec::new();
    let wake_idle = wait_for_interface_changes(
        |t| {
            waits.push(t);
            now.set(now.get() + t as u64);
            false
        },
        || now.get(),
        30_000,
        75,
        250,
    );
    req(
        wake_idle == WatchWake::Fallback && now.get() == 30_000 && waits.len() == 1,
        "Idle watcher did not use a single 30-second fallback wait",
    )?;

    let changes = [0u64, 10, 20];
    let mut next_idx = 0usize;
    now.set(0);
    let wake_burst = wait_for_interface_changes(
        |t| {
            let cur = now.get();
            if next_idx < changes.len() && changes[next_idx] <= cur + (t as u64) {
                now.set(cur.max(changes[next_idx]));
                next_idx += 1;
                true
            } else {
                now.set(cur + t as u64);
                false
            }
        },
        || now.get(),
        30_000,
        75,
        250,
    );
    req(
        wake_burst == WatchWake::Change && now.get() == 95 && next_idx == 3,
        "Interface burst was not coalesced after 75 quiet milliseconds",
    )?;

    let storm: Vec<u64> = (0..=1000).step_by(10).collect();
    next_idx = 0;
    now.set(0);
    let wake_storm = wait_for_interface_changes(
        |t| {
            let cur = now.get();
            if next_idx < storm.len() && storm[next_idx] <= cur + (t as u64) {
                now.set(cur.max(storm[next_idx]));
                next_idx += 1;
                true
            } else {
                now.set(cur + t as u64);
                false
            }
        },
        || now.get(),
        30_000,
        75,
        250,
    );
    req(
        wake_storm == WatchWake::Change && now.get() == 250 && next_idx < storm.len(),
        "Continuous notifications postponed refresh beyond 250 milliseconds",
    )?;

    let order = RefCell::new(String::new());
    run_interface_watch(
        false,
        || {
            order.borrow_mut().push('R');
            Ok(())
        },
        || {
            order.borrow_mut().push('W');
            Ok(())
        },
    )?;
    req(
        order.borrow().as_str() == "R",
        "One-shot policy waited for an interface event",
    )?;

    TEST_SUB_RES.store(NO_ERROR, Ordering::SeqCst);
    TEST_CANCEL_RES.store(NO_ERROR, Ordering::SeqCst);
    TEST_CANCELLATIONS.store(0, Ordering::SeqCst);
    TEST_ALIVE_DURING_CANCEL.store(false, Ordering::SeqCst);

    {
        let watcher = InterfaceChangeWatch::new(true, fake_subscribe, fake_cancel)?;
        let fn_addr = TEST_CB.load(Ordering::SeqCst);
        let ev = TEST_EVENT.load(Ordering::SeqCst);
        let cb: unsafe extern "system" fn(
            *const c_void,
            *const MIB_IPINTERFACE_ROW,
            MIB_NOTIFICATION_TYPE,
        ) = unsafe { std::mem::transmute(fn_addr) };
        unsafe {
            cb(ev as *const c_void, ptr::null(), MibAddInstance);
            cb(ev as *const c_void, ptr::null(), MibParameterNotification);
        }
        req(
            watcher.wait(0, 0, 0)? == WatchWake::Change,
            "Queued interface notification was lost",
        )?;
        req(
            watcher.wait(0, 0, 0)? == WatchWake::Fallback,
            "Queued interface burst was not coalesced",
        )?;
    }

    let mut flags = 0u32;
    let ev_after = TEST_EVENT.load(Ordering::SeqCst) as HANDLE;
    req(
        TEST_CANCELLATIONS.load(Ordering::SeqCst) == 1
            && TEST_ALIVE_DURING_CANCEL.load(Ordering::SeqCst),
        "Notification event closed before an in-flight callback completed",
    )?;
    req(
        unsafe { GetHandleInformation(ev_after, &mut flags) } == 0,
        "Cancelled watcher leaked its event",
    )?;

    TEST_SUB_RES.store(ERROR_NOT_SUPPORTED, Ordering::SeqCst);
    {
        let watcher = InterfaceChangeWatch::new(true, fake_subscribe, fake_cancel)?;
        req(
            watcher.wait(0, 0, 0)? == WatchWake::Fallback,
            "Registration failure disabled fallback refreshes",
        )?;
    }

    TEST_SUB_RES.store(NO_ERROR, Ordering::SeqCst);
    TEST_CANCEL_RES.store(ERROR_GEN_FAILURE, Ordering::SeqCst);
    {
        let _watcher = InterfaceChangeWatch::new(true, fake_subscribe, fake_cancel)?;
    }
    let retained_ev = TEST_EVENT.load(Ordering::SeqCst) as HANDLE;
    req(
        unsafe { GetHandleInformation(retained_ev, &mut flags) } != 0,
        "Cancellation failure closed a handle still reachable by callbacks",
    )?;
    unsafe { CloseHandle(retained_ev) };

    let initial_delivered;
    {
        let watcher = InterfaceChangeWatch::new(true, real_initial_subscribe, real_initial_cancel)?;
        req(
            SYS_SUB_RES.load(Ordering::SeqCst) == NO_ERROR,
            "Real interface notification registration failed",
        )?;
        initial_delivered = watcher.wait(5000, 0, 0)? == WatchWake::Change;
    }
    req(
        SYS_CANCEL_RES.load(Ordering::SeqCst) == NO_ERROR,
        "Real interface notification cancellation failed",
    )?;
    req(
        initial_delivered,
        "Windows did not deliver its initial interface registration callback",
    )?;

    println!(
        "PASS: watch fallback, bounded debounce, immediate policy, queued events, and callback lifetime"
    );
    println!(
        "PASS: real Windows interface notification registration, initial callback, and cancellation"
    );
    Ok(())
}

// --- Guard Installer / Uninstaller (replaces install-app-vpn-guard.ps1) ------

fn discover_appx_guard_prefixes() -> Vec<String> {
    let mut records = Vec::new();
    let subkey = to_wide(
        "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages",
    );
    let mut hkey: HKEY = ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) }
        != ERROR_SUCCESS
    {
        return records;
    }

    let local_app_data = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let mut idx = 0u32;
    loop {
        let mut name_buf = vec![0u16; 512];
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            break;
        }
        idx += 1;
        let pkg_full_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let is_claude =
            pkg_full_name.starts_with("Claude_") || pkg_full_name.starts_with("Anthropic.Claude_");
        let is_openai = pkg_full_name.starts_with("OpenAI.Codex_")
            || pkg_full_name.starts_with("OpenAI.ChatGPT_");
        if !is_claude && !is_openai {
            continue;
        }

        let pkg_key_w = to_wide(&pkg_full_name);
        let mut sub_hkey: HKEY = ptr::null_mut();
        if unsafe { RegOpenKeyExW(hkey, pkg_key_w.as_ptr(), 0, KEY_READ, &mut sub_hkey) }
            == ERROR_SUCCESS
        {
            let val_name = to_wide("PackageRootFolder");
            let mut val_buf = vec![0u8; 2048];
            let mut val_size = val_buf.len() as u32;
            let mut val_type = 0u32;
            if unsafe {
                RegQueryValueExW(
                    sub_hkey,
                    val_name.as_ptr(),
                    ptr::null_mut(),
                    &mut val_type,
                    val_buf.as_mut_ptr(),
                    &mut val_size,
                )
            } == ERROR_SUCCESS
                && val_size >= 2
            {
                let u16_slice = unsafe {
                    std::slice::from_raw_parts(
                        val_buf.as_ptr().cast::<u16>(),
                        (val_size as usize) / 2,
                    )
                };
                let root_folder = from_wide(u16_slice);
                if let Some(parent) = Path::new(&root_folder).parent() {
                    let pkg_name = pkg_full_name.split('_').next().unwrap_or(&pkg_full_name);
                    let prefix = parent.join(format!("{pkg_name}_"));
                    records.push(format!("D|{}", prefix.to_string_lossy()));
                }
            }
            unsafe { RegCloseKey(sub_hkey) };
        }

        if is_claude && !local_app_data.is_empty() {
            // PackageFamilyName = <Name>_<PublisherId> (first and last underscore-separated parts)
            let parts: Vec<&str> = pkg_full_name.split('_').collect();
            if parts.len() >= 2 {
                let family = format!("{}_{}", parts[0], parts[parts.len() - 1]);
                let virtual_code = Path::new(&local_app_data)
                    .join("Packages")
                    .join(family)
                    .join("LocalCache\\Roaming\\Claude\\claude-code");
                records.push(format!(
                    "D|{virtually}\\",
                    virtually = virtual_code.to_string_lossy().trim_end_matches('\\')
                ));
            }
        }
    }
    unsafe { RegCloseKey(hkey) };
    records
}

fn discover_running_guard_native_images() -> Vec<String> {
    let mut out = BTreeSet::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == (-1isize as HANDLE) {
        return Vec::new();
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let name = from_wide(&entry.szExeFile);
            let stem = name
                .strip_suffix(".exe")
                .or_else(|| name.strip_suffix(".EXE"))
                .unwrap_or(&name);
            if matches!(
                stem.to_ascii_lowercase().as_str(),
                "claude" | "chatgpt" | "codex" | "codex-code-mode-host"
            ) {
                let proc_h = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION,
                        FALSE,
                        entry.th32ProcessID,
                    )
                };
                if !proc_h.is_null() {
                    let mut img_buf = vec![0u16; 32768];
                    let mut sz = img_buf.len() as u32;
                    // Flag 1 = PROCESS_NAME_NATIVE (\Device\HarddiskVolume...)
                    if unsafe {
                        QueryFullProcessImageNameW(proc_h, 1, img_buf.as_mut_ptr(), &mut sz)
                    } != 0
                    {
                        let native = String::from_utf16_lossy(&img_buf[..sz as usize]);
                        if !native.is_empty() {
                            out.insert(format!("N|{native}"));
                        }
                    }
                    unsafe { CloseHandle(proc_h) };
                }
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    out.into_iter().collect()
}

pub fn build_guard_plan_records(adapter_alias: &str) -> Result<Vec<String>> {
    if adapter_alias.is_empty() || adapter_alias.contains(['\r', '\n', '|']) {
        return Err(AppError::Guard(
            "Недопустимое имя VPN-интерфейса.".to_string(),
        ));
    }
    let mut records = vec![format!("A|{adapter_alias}")];
    records.extend(discover_appx_guard_prefixes());

    if let Ok(appdata) = std::env::var("APPDATA") {
        let p = Path::new(&appdata).join("Claude\\claude-code");
        records.push(
            format!("D|{}\\ ", p.to_string_lossy().trim_end_matches('\\'))
                .trim_end()
                .to_string(),
        );
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        for sub in ["OpenAI\\Codex\\bin", "AnthropicClaude"] {
            let p = Path::new(&local).join(sub);
            records.push(
                format!("D|{}\\ ", p.to_string_lossy().trim_end_matches('\\'))
                    .trim_end()
                    .to_string(),
            );
        }
    }
    records.extend(discover_running_guard_native_images());
    if records.len() < 2 {
        return Err(AppError::Guard(
            "Не найдены установленные Claude или ChatGPT/Codex.".to_string(),
        ));
    }
    Ok(records)
}

pub fn run_guard_install(adapter_alias: &str, plan_only: bool) -> Result<()> {
    let records = build_guard_plan_records(adapter_alias)?;
    println!("Защищаемые приложения: Claude и ChatGPT/Codex, включая найденные фоновые EXE.");
    println!(
        "Разрешённый VPN-интерфейс: {adapter_alias}; другие интерфейсы блокируются для этих EXE по IPv4 и IPv6."
    );
    println!("Локальные соединения внутри компьютера (loopback) сохраняются.");
    if plan_only {
        for r in &records {
            println!("{r}");
        }
        return Ok(());
    }

    ensure_elevated("Для установки системных WFP-фильтров нужны права администратора Windows.")?;

    // Проверяем работу ядерных WFP-фильтров на себе до установки постоянных правил.
    run_guard_probe(adapter_alias)?;

    let prog_files =
        std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string());
    let install_dir = Path::new(&prog_files).join("AmneziaAppVpnGuard");
    let target_exe = install_dir.join("amnezia-route-sync.exe");
    let config_path = install_dir.join("programs.txt");

    fs::create_dir_all(&install_dir)?;
    // Защищаем каталог от записи непривилегированным пользователем (задача работает под SYSTEM).
    let _ = Command::new("icacls.exe")
        .args([
            &install_dir.to_string_lossy(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-32-545:(OI)(CI)RX",
        ])
        .output();

    let _ = stop_scheduled_task(GUARD_TASK_NAME);

    if config_path.exists() {
        let _ = fs::copy(&config_path, install_dir.join("programs.txt.previous"));
    }
    let current_exe = std::env::current_exe()?;
    replace_windows_executable(&current_exe, &target_exe)?;
    let _ = fs::remove_file(target_exe.with_extension("old.exe"));
    // Удаляем старые файлы v2, если остались
    let _ = fs::remove_file(install_dir.join("app-vpn-guard.exe"));
    let _ = fs::remove_file(install_dir.join("install-app-vpn-guard.ps1"));

    let mut config_text = records.join("\n");
    config_text.push('\n');
    atomic_write(&config_path, config_text.as_bytes())?;

    run_guard_apply(&config_path, false)?;

    let exe_escaped = super::xml_escape(&target_exe.to_string_lossy());
    let args_escaped = super::xml_escape(&format!("guard watch \"{}\"", config_path.display()));
    let dir_escaped = super::xml_escape(&install_dir.to_string_lossy());
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
         <Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
           <Triggers>\n\
             <BootTrigger><Enabled>true</Enabled></BootTrigger>\n\
             <LogonTrigger><Enabled>true</Enabled></LogonTrigger>\n\
           </Triggers>\n\
           <Principals>\n\
             <Principal id=\"Author\">\n\
               <UserId>S-1-5-18</UserId>\n\
               <RunLevel>HighestAvailable</RunLevel>\n\
             </Principal>\n\
           </Principals>\n\
           <Settings>\n\
             <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n\
             <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
             <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
             <StartWhenAvailable>true</StartWhenAvailable>\n\
             <Hidden>true</Hidden>\n\
             <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n\
             <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>\n\
           </Settings>\n\
           <Actions Context=\"Author\">\n\
             <Exec>\n\
               <Command>{exe_escaped}</Command>\n\
               <Arguments>{args_escaped}</Arguments>\n\
               <WorkingDirectory>{dir_escaped}</WorkingDirectory>\n\
             </Exec>\n\
           </Actions>\n\
         </Task>"
    );
    register_scheduled_task_xml(GUARD_TASK_NAME, &xml)?;
    let _ = Command::new("schtasks.exe")
        .args(["/Run", "/TN", GUARD_TASK_NAME])
        .output();

    run_guard_status()?;
    println!(
        "Установлено: {}. Постоянная WFP-защита активна.",
        target_exe.display()
    );
    Ok(())
}

pub fn run_guard_uninstall() -> Result<()> {
    ensure_elevated("Для снятия системных WFP-фильтров нужны права администратора Windows.")?;
    let _ = stop_scheduled_task(GUARD_TASK_NAME);
    run_guard_remove()?;
    let _ = delete_scheduled_task(GUARD_TASK_NAME);
    if scheduled_task_exists(GUARD_TASK_NAME) {
        return Err(AppError::Guard(format!(
            "Не удалось удалить Scheduled Task {GUARD_TASK_NAME}."
        )));
    }
    let prog_files =
        std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string());
    let install_dir = Path::new(&prog_files).join("AmneziaAppVpnGuard");
    remove_install_dir_respecting_running_exe(&install_dir, None)?;
    println!("Защита приложений снята. Другие фильтры Windows и Amnezia сохранены.");
    Ok(())
}
