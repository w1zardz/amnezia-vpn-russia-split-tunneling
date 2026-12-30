pub mod ingest;
pub mod startup;
pub mod wfp;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, ERROR_SUCCESS,
    FALSE, FILETIME, FreeLibrary, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    GetBestRoute2, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET6, AF_UNSPEC, SOCKADDR_IN6, SOCKADDR_INET};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    SID_NAME_USE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FlushFileBuffers, OPEN_EXISTING, ReadFile, SYNCHRONIZE,
    WriteFile,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    KEY_WRITE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegFlushKey, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOPPED, StartServiceW,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexExW, GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, MUTEX_MODIFY_STATE,
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, ReleaseMutex, TerminateProcess, WaitForSingleObject,
};

unsafe extern "system" {
    fn ProcessIdToSessionId(dwProcessId: u32, pSessionId: *mut u32) -> i32;
}
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
};

use crate::error::{AppError, Result};
use crate::qt::{decode_windows_registry_variant, encode_windows_registry_variant};
use crate::sync::{
    IPV6_PROBE_HOST, IPV6_PROBE_PORT, LIST_FULL_DOMAINS, LIST_LITE, PlatformBackend,
    ROUTE_MODE_VPN_ALL_EXCEPT_SITES, RoutingState, SessionState, SyncOptions, run_self_test,
    run_sync,
};
use crate::util::{atomic_write_executable, atomic_write_private, json_bytes, strip_utf8_bom};

const DEFAULT_AMNEZIA_REG_ROOT: &str = "Software\\AmneziaVPN.ORG\\AmneziaVPN";
const ROUTING_VALUE_NAMES: [&str; 3] = ["ExceptSites", "routeMode", "sitesSplitTunnelingEnabled"];
const DAEMON_SERVICE_NAME: &str = "AmneziaVPN-service";
const TUNNEL_SERVICE_NAME: &str = "AmneziaWGTunnel$AmneziaVPN";
const AMNEZIA_PIPE_NAME: &str = "\\\\.\\pipe\\amneziavpn";
const CLIENT_DESCENDANTS_FILE: &str = "privacy-client-descendants.json";
const SMB_STATE_FILE: &str = "smb-multichannel.json";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn from_wide(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

unsafe fn wide_ptr_to_string(ptr_w: *const u16) -> String {
    if ptr_w.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while unsafe { *ptr_w.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr_w, len) })
}

pub fn is_elevated() -> bool {
    let mut token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    unsafe { CloseHandle(token) };
    ok != 0 && elevation.TokenIsElevated != 0
}

pub fn ensure_elevated(message: &str) -> Result<()> {
    if is_elevated() {
        Ok(())
    } else {
        Err(AppError::Update(message.to_string()))
    }
}

fn token_sid_and_account(token: HANDLE) -> Result<(String, String)> {
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(AppError::Update(
            "не удалось определить SID токена".to_string(),
        ));
    }
    let mut buf = vec![0u8; needed as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(AppError::Update(
            "GetTokenInformation(TokenUser) завершился ошибкой".to_string(),
        ));
    }
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid = token_user.User.Sid;

    let mut sid_str_ptr: *mut u16 = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_str_ptr) } == 0 || sid_str_ptr.is_null() {
        return Err(AppError::Update(
            "ConvertSidToStringSidW завершился ошибкой".to_string(),
        ));
    }
    let sid_string = unsafe { wide_ptr_to_string(sid_str_ptr) };
    unsafe { LocalFree(sid_str_ptr.cast()) };

    let mut name_len = 256u32;
    let mut domain_len = 256u32;
    let mut name_buf = vec![0u16; name_len as usize];
    let mut domain_buf = vec![0u16; domain_len as usize];
    let mut sid_use: SID_NAME_USE = 0;
    let account = if unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            name_buf.as_mut_ptr(),
            &mut name_len,
            domain_buf.as_mut_ptr(),
            &mut domain_len,
            &mut sid_use,
        )
    } != 0
    {
        let user = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let dom = String::from_utf16_lossy(&domain_buf[..domain_len as usize]);
        if dom.is_empty() {
            user
        } else {
            format!("{dom}\\{user}")
        }
    } else {
        std::env::var("USERNAME").unwrap_or_else(|_| sid_string.clone())
    };

    Ok((account, sid_string))
}

pub fn current_user_name_and_sid() -> Result<(String, String)> {
    let mut token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(AppError::Update(
            "OpenProcessToken текущего процесса завершился ошибкой".to_string(),
        ));
    }
    let res = token_sid_and_account(token);
    unsafe { CloseHandle(token) };
    res
}

fn process_owner_sid(pid: u32) -> Option<String> {
    let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if proc_h.is_null() {
        return None;
    }
    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(proc_h, TOKEN_QUERY, &mut token) };
    if ok == 0 {
        unsafe { CloseHandle(proc_h) };
        return None;
    }
    let sid = token_sid_and_account(token).ok().map(|(_, s)| s);
    unsafe {
        CloseHandle(token);
        CloseHandle(proc_h);
    }
    sid
}

fn current_session_id() -> u32 {
    let mut session_id = 0u32;
    let _ = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
    session_id
}

fn process_session_id(pid: u32) -> Option<u32> {
    let mut sid = 0u32;
    if unsafe { ProcessIdToSessionId(pid, &mut sid) } != 0 {
        Some(sid)
    } else {
        None
    }
}

pub fn register_scheduled_task_xml(task_name: &str, xml: &str) -> Result<()> {
    let temp_path = std::env::temp_dir().join(format!(
        "amnezia-task-{}-{}.xml",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    // schtasks.exe требует UTF-16LE с BOM при encoding="UTF-16" в заголовке XML.
    let mut utf16_bytes = Vec::with_capacity(2 + xml.len() * 2);
    utf16_bytes.extend_from_slice(&[0xFF, 0xFE]);
    for u in xml.encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&temp_path, &utf16_bytes)?;
    let out = Command::new("schtasks.exe")
        .args([
            "/Create",
            "/TN",
            task_name,
            "/XML",
            &temp_path.to_string_lossy(),
            "/F",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = fs::remove_file(&temp_path);
    let out = out?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(AppError::Update(format!(
            "schtasks /Create ({task_name}) завершился ошибкой: {} {}",
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(())
}

pub fn stop_scheduled_task(task_name: &str) -> Result<()> {
    let _ = Command::new("schtasks.exe")
        .args(["/End", "/TN", task_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    Ok(())
}

pub fn delete_scheduled_task(task_name: &str) -> Result<()> {
    let _ = Command::new("schtasks.exe")
        .args(["/Delete", "/TN", task_name, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    Ok(())
}

pub(crate) fn scheduled_task_exists(task_name: &str) -> bool {
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", task_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

pub(crate) fn query_scheduled_task_xml(task_name: &str) -> Option<String> {
    let out = Command::new("schtasks.exe")
        .args(["/Query", "/TN", task_name, "/XML"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    if out.stdout.starts_with(&[0xFF, 0xFE]) && (out.stdout.len() & 1) == 0 {
        let mut u16s = Vec::with_capacity(out.stdout.len() / 2);
        for chunk in out.stdout[2..].chunks_exact(2) {
            u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        return Some(String::from_utf16_lossy(&u16s));
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

// --- SCM & Services ----------------------------------------------------------

fn query_service_state(service_name: &str) -> Option<(u32, u32)> {
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return None;
    }
    let name_w = to_wide(service_name);
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        unsafe { CloseServiceHandle(scm) };
        return None;
    }
    let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    if ok != 0 {
        Some((ssp.dwCurrentState, ssp.dwProcessId))
    } else {
        None
    }
}

pub fn is_service_running(service_name: &str) -> bool {
    query_service_state(service_name).is_some_and(|(st, _)| st == SERVICE_RUNNING)
}

fn start_windows_service(service_name: &str, timeout: Duration) -> Result<()> {
    if let Some((SERVICE_RUNNING, _)) = query_service_state(service_name) {
        return Ok(());
    }
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(AppError::Update(
            "OpenSCManagerW завершился ошибкой".to_string(),
        ));
    }
    let name_w = to_wide(service_name);
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        let code = unsafe { GetLastError() };
        unsafe { CloseServiceHandle(scm) };
        if code == ERROR_SERVICE_DOES_NOT_EXIST {
            return Ok(());
        }
        return Err(AppError::Update(format!(
            "не удалось открыть службу {service_name}: ошибка {code}"
        )));
    }
    let _ = unsafe { StartServiceW(svc, 0, ptr::null()) };
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if query_service_state(service_name).is_some_and(|(st, _)| st == SERVICE_RUNNING) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(AppError::Update(format!(
        "Служба {service_name} не запустилась за {} секунд",
        timeout.as_secs()
    )))
}

fn stop_windows_service_hard(service_name: &str, timeout: Duration) -> Result<()> {
    let Some((initial_state, _)) = query_service_state(service_name) else {
        return Ok(());
    };
    if initial_state == SERVICE_STOPPED {
        return Ok(());
    }
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if !scm.is_null() {
        let name_w = to_wide(service_name);
        let svc =
            unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS) };
        if !svc.is_null() {
            let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            let ok = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut st) };
            let err = unsafe { GetLastError() };
            unsafe { CloseServiceHandle(svc) };
            if ok == 0 && err != ERROR_SERVICE_NOT_ACTIVE && err != ERROR_SERVICE_DOES_NOT_EXIST {
                eprintln!("ПРЕДУПРЕЖДЕНИЕ: SCM не принял stop для {service_name} (код {err})");
            }
        }
        unsafe { CloseServiceHandle(scm) };
    }

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match query_service_state(service_name) {
            None | Some((SERVICE_STOPPED, _)) => return Ok(()),
            _ => thread::sleep(Duration::from_millis(250)),
        }
    }

    if let Some((state, pid)) = query_service_state(service_name) {
        if state != SERVICE_STOPPED && pid > 0 {
            let (exe_opt, _) = query_process_details(pid);
            let is_amnezia_svc = exe_opt
                .as_deref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| {
                    let low = n.to_ascii_lowercase();
                    low.contains("amnezia") || low.contains("wireguard")
                });
            if is_amnezia_svc {
                let proc_h = unsafe { OpenProcess(PROCESS_TERMINATE, FALSE, pid) };
                if !proc_h.is_null() {
                    let _ = unsafe { TerminateProcess(proc_h, 1) };
                    unsafe { CloseHandle(proc_h) };
                }
            }
        }
    }
    let kill_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < kill_deadline {
        match query_service_state(service_name) {
            None | Some((SERVICE_STOPPED, _)) => return Ok(()),
            _ => thread::sleep(Duration::from_millis(250)),
        }
    }
    Err(AppError::Update(format!(
        "Служба {service_name} не остановилась"
    )))
}

// --- Named Pipe IPC (\\.\pipe\amneziavpn) ------------------------------------

fn query_amnezia_pipe_blocking(json_line: &str, timeout_ms: u32) -> Option<serde_json::Value> {
    let pipe_w = to_wide(AMNEZIA_PIPE_NAME);
    if unsafe { WaitNamedPipeW(pipe_w.as_ptr(), timeout_ms) } == 0 {
        // Pipe может быть уже свободен и не требовать ожидания, пробуем CreateFileW напрямую.
    }
    let handle = unsafe {
        CreateFileW(
            pipe_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }

    let mut req = json_line.as_bytes().to_vec();
    if !req.ends_with(b"\n") {
        req.push(b'\n');
    }
    let mut written = 0u32;
    let w_ok = unsafe {
        WriteFile(
            handle,
            req.as_ptr().cast(),
            req.len() as u32,
            &mut written,
            ptr::null_mut(),
        )
    };
    if w_ok == 0 || written != req.len() as u32 {
        unsafe { CloseHandle(handle) };
        return None;
    }
    let _ = unsafe { FlushFileBuffers(handle) };

    let mut resp_buf = vec![0u8; 8192];
    let mut total = 0usize;
    while total < resp_buf.len() {
        let mut got = 0u32;
        let r_ok = unsafe {
            ReadFile(
                handle,
                resp_buf[total..].as_mut_ptr().cast(),
                (resp_buf.len() - total) as u32,
                &mut got,
                ptr::null_mut(),
            )
        };
        if r_ok == 0 || got == 0 {
            break;
        }
        total += got as usize;
        if resp_buf[..total].contains(&b'\n') {
            break;
        }
    }
    unsafe { CloseHandle(handle) };

    if total == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&resp_buf[..total]);
    let first_line = text.lines().next()?.trim();
    serde_json::from_str(first_line).ok()
}

fn query_amnezia_pipe(json_line: &str, timeout_ms: u32) -> Option<serde_json::Value> {
    let req_line = json_line.to_string();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = tx.send(query_amnezia_pipe_blocking(&req_line, timeout_ms));
    });
    let hard_cap = Duration::from_millis(u64::from(timeout_ms.max(500)) + 1_500);
    rx.recv_timeout(hard_cap).ok().flatten()
}

fn daemon_has_handshake(val: &serde_json::Value) -> bool {
    val.get("type").and_then(|v| v.as_str()) == Some("status")
        && val.get("connected").and_then(|v| v.as_bool()) == Some(true)
        && val
            .get("date")
            .and_then(|v| v.as_str())
            .is_some_and(|d| !d.trim().is_empty())
}

fn request_daemon_disconnect() -> bool {
    query_amnezia_pipe(r#"{"type":"deactivate"}"#, 1000)
        .is_some_and(|v| v.get("type").and_then(|t| t.as_str()) == Some("disconnected"))
}

// --- Process & Adapter Inspection --------------------------------------------

#[derive(Debug, Clone)]
struct WinProcRow {
    pid: u32,
    ppid: u32,
    session_id: u32,
    exe_name: String,
    exe_path: Option<PathBuf>,
    created_iso: Option<String>,
}

fn filetime_to_iso(ft: FILETIME) -> Option<String> {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    if ticks == 0 {
        return None;
    }
    // Windows FILETIME epoch: 1601-01-01 -> Unix epoch offset = 11_644_473_600 seconds
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let unix_100ns = ticks.checked_sub(EPOCH_DIFF_100NS)?;
    let secs = (unix_100ns / 10_000_000) as i64;
    let nanos = ((unix_100ns % 10_000_000) * 100) as u32;
    let dt: DateTime<Utc> = Utc.timestamp_opt(secs, nanos).single()?;
    Some(dt.to_rfc3339())
}

fn query_process_details(pid: u32) -> (Option<PathBuf>, Option<String>) {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if h.is_null() {
        return (None, None);
    }
    let mut img_buf = vec![0u16; 4096];
    let mut sz = img_buf.len() as u32;
    let path = if unsafe { QueryFullProcessImageNameW(h, 0, img_buf.as_mut_ptr(), &mut sz) } != 0 {
        Some(PathBuf::from(String::from_utf16_lossy(
            &img_buf[..sz as usize],
        )))
    } else {
        None
    };

    let mut create_ft = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit_ft = create_ft;
    let mut kernel_ft = create_ft;
    let mut user_ft = create_ft;
    let created = if unsafe {
        GetProcessTimes(
            h,
            &mut create_ft,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        )
    } != 0
    {
        filetime_to_iso(create_ft)
    } else {
        None
    };
    unsafe { CloseHandle(h) };
    (path, created)
}

fn query_process_command_line(pid: u32) -> Option<String> {
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }
    type NtQueryInfoFn = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

    let ntdll_w = to_wide("ntdll.dll");
    let ntdll = unsafe { GetModuleHandleW(ntdll_w.as_ptr()) };
    if ntdll.is_null() {
        return None;
    }
    let proc_addr = unsafe { GetProcAddress(ntdll, c"NtQueryInformationProcess".as_ptr().cast()) }?;
    let nt_query: NtQueryInfoFn = unsafe { std::mem::transmute(proc_addr) };

    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if h.is_null() {
        return None;
    }
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    let mut needed = 0u32;
    let _ = unsafe {
        nt_query(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 || needed > 262_144 {
        unsafe { CloseHandle(h) };
        return None;
    }
    let mut buf_u64 = vec![0u64; (needed as usize).div_ceil(8)];
    let status = unsafe {
        nt_query(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf_u64.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    unsafe { CloseHandle(h) };
    if status != 0 || needed < std::mem::size_of::<UnicodeString>() as u32 {
        return None;
    }
    let ustr = unsafe { &*(buf_u64.as_ptr().cast::<UnicodeString>()) };
    if ustr.buffer.is_null() || ustr.length == 0 {
        return Some(String::new());
    }
    let u16_len = (ustr.length as usize) / 2;
    let slice = unsafe { std::slice::from_raw_parts(ustr.buffer, u16_len) };
    Some(String::from_utf16_lossy(slice))
}

fn snapshot_win_processes() -> Vec<WinProcRow> {
    snapshot_matching_processes(|_| true)
}

fn snapshot_matching_processes(matches: impl Fn(&str) -> bool) -> Vec<WinProcRow> {
    let mut rows = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return rows;
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut available = unsafe { Process32FirstW(snap, &mut entry) };
    while available != 0 {
        let exe_name = from_wide(&entry.szExeFile);
        if matches(&exe_name) {
            let pid = entry.th32ProcessID;
            let ppid = entry.th32ParentProcessID;
            let session_id = process_session_id(pid).unwrap_or(u32::MAX);
            let (exe_path, created_iso) = query_process_details(pid);
            rows.push(WinProcRow {
                pid,
                ppid,
                session_id,
                exe_name,
                exe_path,
                created_iso,
            });
        }
        available = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };
    rows
}

fn gui_pids_in_current_session() -> Vec<(u32, Option<PathBuf>)> {
    let my_session = current_session_id();
    snapshot_matching_processes(|name| name.eq_ignore_ascii_case("AmneziaVPN.exe"))
        .into_iter()
        .filter(|p| p.session_id == my_session)
        .map(|p| (p.pid, p.exe_path))
        .collect()
}

pub fn is_amnezia_gui_running_in_current_session() -> bool {
    !gui_pids_in_current_session().is_empty()
}

fn is_vpn_adapter_up() -> bool {
    let mut buf_len: u32 = 32_768;
    let mut buf = vec![0u8; buf_len as usize];
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    for attempt in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_len,
            )
        };
        if rc != ERROR_BUFFER_OVERFLOW || attempt == 2 {
            if rc != ERROR_SUCCESS {
                return false;
            }
            break;
        }
        buf.resize(buf_len as usize, 0);
    }
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        let ad = unsafe { &*cur };
        if ad.OperStatus == IfOperStatusUp {
            let friendly = unsafe { wide_ptr_to_string(ad.FriendlyName) };
            let desc = unsafe { wide_ptr_to_string(ad.Description) };
            let combined = format!("{friendly} {desc}").to_ascii_lowercase();
            if combined.contains("amnezia") {
                return true;
            }
        }
        cur = ad.Next;
    }
    false
}

fn is_amnezia_userspace_tunnel_running() -> bool {
    let Ok(amnezia_exe) = find_amnezia_exe() else {
        return false;
    };
    let Some(parent_dir) = amnezia_exe.parent() else {
        return false;
    };
    let prefix = format!(
        "{}\\",
        parent_dir
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    );
    for p in snapshot_matching_processes(|name| {
        ["openvpn.exe", "xray.exe", "ss-local.exe"]
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
    }) {
        if let Some(ref path) = p.exe_path {
            if path
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(&prefix)
            {
                return true;
            }
        }
    }
    false
}

fn is_tunnel_running() -> bool {
    is_service_running(TUNNEL_SERVICE_NAME)
        || is_vpn_adapter_up()
        || is_amnezia_userspace_tunnel_running()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum TunnelReadiness {
    Waiting,
    WireGuardHandshake,
    WireGuardTraffic,
    OtherTunnel,
}

fn tunnel_readiness() -> TunnelReadiness {
    if let Some((state, _)) = query_service_state(TUNNEL_SERVICE_NAME) {
        if state == SERVICE_RUNNING && is_vpn_adapter_up() {
            if let Some(val) = query_amnezia_pipe(r#"{"type":"status"}"#, 500) {
                return wireguard_readiness(&val);
            }
        }
        return TunnelReadiness::Waiting;
    }
    if is_vpn_adapter_up() || is_amnezia_userspace_tunnel_running() {
        TunnelReadiness::OtherTunnel
    } else {
        TunnelReadiness::Waiting
    }
}

fn wireguard_readiness(status: &serde_json::Value) -> TunnelReadiness {
    if !daemon_has_handshake(status) {
        TunnelReadiness::Waiting
    } else if status
        .get("rxBytes")
        .and_then(|v| v.as_u64())
        .unwrap_or_default()
        > 0
    {
        TunnelReadiness::WireGuardTraffic
    } else {
        TunnelReadiness::WireGuardHandshake
    }
}

fn is_tunnel_ready() -> bool {
    tunnel_readiness() != TunnelReadiness::Waiting
}

pub fn find_amnezia_exe() -> Result<PathBuf> {
    for (_, path_opt) in gui_pids_in_current_session() {
        if let Some(p) = path_opt {
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    let mut candidates = Vec::new();
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(base) = std::env::var(env_key) {
            candidates.push(Path::new(&base).join("AmneziaVPN").join("AmneziaVPN.exe"));
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(
            Path::new(&local)
                .join("Programs")
                .join("AmneziaVPN")
                .join("AmneziaVPN.exe"),
        );
    }

    // Fallback: ImagePath службы AmneziaVPN-service в HKLM
    let svc_sub = to_wide("SYSTEM\\CurrentControlSet\\Services\\AmneziaVPN-service");
    let mut hkey: HKEY = ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, svc_sub.as_ptr(), 0, KEY_READ, &mut hkey) }
        == ERROR_SUCCESS
    {
        if let Some((_, raw_bytes)) = reg_read_raw_value(hkey, "ImagePath") {
            let text = decode_reg_sz_bytes(&raw_bytes);
            let trimmed = text.trim_matches('"');
            if let Some(idx) = trimmed.to_ascii_lowercase().find(".exe") {
                let svc_exe = PathBuf::from(&trimmed[..idx + 4]);
                if let Some(dir) = svc_exe.parent() {
                    candidates.push(dir.join("AmneziaVPN.exe"));
                }
            }
        }
        unsafe { RegCloseKey(hkey) };
    }

    for cand in candidates {
        if cand.is_file() {
            return Ok(cand.canonicalize().map(clean_windows_path).unwrap_or(cand));
        }
    }
    Err(AppError::Update(
        "Не найден AmneziaVPN.exe. Установите AmneziaVPN 5.x и повторите.".to_string(),
    ))
}

pub(crate) fn clean_windows_path(p: PathBuf) -> PathBuf {
    let raw = p.to_string_lossy();
    match raw.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with(r"UNC\") => PathBuf::from(rest),
        _ => p,
    }
}

fn read_pe_product_version(exe_path: &Path) -> Result<String> {
    #[repr(C)]
    struct VsFixedFileInfo {
        signature: u32,
        struc_version: u32,
        file_version_ms: u32,
        file_version_ls: u32,
        product_version_ms: u32,
        product_version_ls: u32,
        rest: [u32; 7],
    }
    type GetSizeFn = unsafe extern "system" fn(*const u16, *mut u32) -> u32;
    type GetInfoFn = unsafe extern "system" fn(*const u16, u32, u32, *mut c_void) -> i32;
    type QueryValFn =
        unsafe extern "system" fn(*const c_void, *const u16, *mut *mut c_void, *mut u32) -> i32;

    let dll_w = to_wide("version.dll");
    let lib = unsafe {
        LoadLibraryExW(
            dll_w.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if lib.is_null() {
        return Err(AppError::Update(
            "не удалось загрузить version.dll".to_string(),
        ));
    }

    let result = (|| -> Result<String> {
        let p_size = unsafe { GetProcAddress(lib, c"GetFileVersionInfoSizeW".as_ptr().cast()) }
            .ok_or_else(|| AppError::Update("нет GetFileVersionInfoSizeW".to_string()))?;
        let p_info = unsafe { GetProcAddress(lib, c"GetFileVersionInfoW".as_ptr().cast()) }
            .ok_or_else(|| AppError::Update("нет GetFileVersionInfoW".to_string()))?;
        let p_query = unsafe { GetProcAddress(lib, c"VerQueryValueW".as_ptr().cast()) }
            .ok_or_else(|| AppError::Update("нет VerQueryValueW".to_string()))?;

        let get_size: GetSizeFn = unsafe { std::mem::transmute(p_size) };
        let get_info: GetInfoFn = unsafe { std::mem::transmute(p_info) };
        let query_val: QueryValFn = unsafe { std::mem::transmute(p_query) };

        let path_w = to_wide(&exe_path.to_string_lossy());
        let mut handle = 0u32;
        let sz = unsafe { get_size(path_w.as_ptr(), &mut handle) };
        if sz == 0 {
            return Err(AppError::Update(format!(
                "не удалось прочитать версию {}",
                exe_path.display()
            )));
        }
        let mut buf = vec![0u8; sz as usize];
        if unsafe { get_info(path_w.as_ptr(), 0, sz, buf.as_mut_ptr().cast()) } == 0 {
            return Err(AppError::Update(format!(
                "GetFileVersionInfoW не прочитал {}",
                exe_path.display()
            )));
        }
        let root_w = to_wide("\\");
        let mut ffi_ptr: *mut c_void = ptr::null_mut();
        let mut ffi_len = 0u32;
        if unsafe {
            query_val(
                buf.as_ptr().cast(),
                root_w.as_ptr(),
                &mut ffi_ptr,
                &mut ffi_len,
            )
        } == 0
            || ffi_ptr.is_null()
            || (ffi_len as usize) < std::mem::size_of::<VsFixedFileInfo>()
        {
            return Err(AppError::Update(
                "VerQueryValueW не вернул VS_FIXEDFILEINFO".to_string(),
            ));
        }
        let ffi = unsafe { &*(ffi_ptr.cast::<VsFixedFileInfo>()) };
        let major = (ffi.product_version_ms >> 16) & 0xffff;
        let minor = ffi.product_version_ms & 0xffff;
        let build = (ffi.product_version_ls >> 16) & 0xffff;
        let rev = ffi.product_version_ls & 0xffff;
        Ok(format!("{major}.{minor}.{build}.{rev}"))
    })();

    unsafe { FreeLibrary(lib) };
    result
}

// --- Windows Registry Helpers ------------------------------------------------

fn decode_reg_sz_bytes(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        units.push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    from_wide(&units)
}

pub(crate) fn reg_read_raw_value_checked(hkey: HKEY, name: &str) -> Result<Option<(u32, Vec<u8>)>> {
    let name_w = to_wide(name);
    let mut val_type = 0u32;
    let mut size = 0u32;
    let rc1 = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            ptr::null_mut(),
            &mut val_type,
            ptr::null_mut(),
            &mut size,
        )
    };
    if rc1 == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc1 != ERROR_SUCCESS && rc1 != ERROR_MORE_DATA {
        return Err(AppError::Update(format!(
            "ошибка чтения значения реестра {name}: код {rc1}"
        )));
    }
    for _ in 0..4 {
        let alloc_len = (size as usize).max(1);
        let mut buf = vec![0u8; alloc_len];
        let mut actual_size = alloc_len as u32;
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                ptr::null_mut(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut actual_size,
            )
        };
        if rc2 == ERROR_SUCCESS {
            buf.truncate(actual_size as usize);
            return Ok(Some((val_type, buf)));
        }
        if rc2 == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc2 == ERROR_MORE_DATA {
            size = actual_size.max(size.saturating_mul(2));
            continue;
        }
        return Err(AppError::Update(format!(
            "ошибка чтения данных реестра {name}: код {rc2}"
        )));
    }
    Err(AppError::Update(format!(
        "значение реестра {name} конкурентно меняет размер (ERROR_MORE_DATA)"
    )))
}

fn reg_read_raw_value(hkey: HKEY, name: &str) -> Option<(u32, Vec<u8>)> {
    reg_read_raw_value_checked(hkey, name).ok().flatten()
}

fn hash_registry_tree(root: HKEY, subkey: &str, hasher: &mut Sha256) {
    let sub_w = to_wide(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) } != ERROR_SUCCESS {
        return;
    }

    let mut values: Vec<(String, u32, Vec<u8>)> = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut name_buf = vec![0u16; 1024];
        let mut name_len = name_buf.len() as u32;
        let mut val_type = 0u32;
        let mut data_len = 0u32;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null_mut(),
                &mut val_type,
                ptr::null_mut(),
                &mut data_len,
            )
        };
        if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
            break;
        }
        let vname = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if let Some((vt, raw)) = reg_read_raw_value(hkey, &vname) {
            values.push((vname, vt, raw));
        }
        idx += 1;
    }
    values.sort_by(|a, b| a.0.cmp(&b.0));
    for (vname, vt, raw) in values {
        hasher.update(subkey.as_bytes());
        hasher.update(b"\0");
        hasher.update(vname.as_bytes());
        hasher.update(vt.to_le_bytes());
        hasher.update((raw.len() as u64).to_le_bytes());
        hasher.update(&raw);
    }

    let mut children = Vec::new();
    let mut kidx = 0u32;
    loop {
        let mut kbuf = vec![0u16; 512];
        let mut klen = kbuf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                kidx,
                kbuf.as_mut_ptr(),
                &mut klen,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
            break;
        }
        children.push(String::from_utf16_lossy(&kbuf[..klen as usize]));
        kidx += 1;
    }
    unsafe { RegCloseKey(hkey) };
    children.sort();
    for child in children {
        let child_sub = format!("{subkey}\\{child}");
        hash_registry_tree(root, &child_sub, hasher);
    }
}

// --- Privacy Client Detection & Graceful Window Closing ----------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientKind {
    Desktop,
    Manual,
    Descendant,
}

#[derive(Debug, Clone)]
struct DetectedPrivacyClient {
    pid: u32,
    kind: ClientKind,
    exe_path: Option<PathBuf>,
    created_iso: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrackedWinDescendant {
    id: u32,
    created_at: String,
    owner_sid: String,
    session_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DescendantsDoc {
    version: u32,
    processes: Vec<TrackedWinDescendant>,
}

fn path_components_lower(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn slice_contains_seq(haystack: &[String], needle: &[&str]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.iter().zip(needle.iter()).all(|(a, b)| a == b))
}

fn classify_windows_privacy_process(row: &WinProcRow) -> Option<(&'static str, ClientKind)> {
    let low_name = row.exe_name.to_ascii_lowercase();
    let comps = row
        .exe_path
        .as_ref()
        .map(|p| path_components_lower(p))
        .unwrap_or_default();

    // 1. Claude CLI (claude.exe или node.exe с @anthropic-ai\claude-code)
    if low_name == "claude.exe" {
        let is_cli_path = slice_contains_seq(&comps, &["appdata", "roaming", "npm"])
            || slice_contains_seq(&comps, &["appdata", "local", "programs", "claude-code"])
            || comps.iter().any(|c| c == "claude-code");
        if is_cli_path {
            return Some(("claude-cli", ClientKind::Manual));
        }
    }
    if low_name == "node.exe" {
        if let Some(cmdline) = query_process_command_line(row.pid) {
            let norm = cmdline.replace('/', "\\").to_ascii_lowercase();
            if norm.contains("@anthropic-ai\\claude-code\\") && norm.contains("cli.js") {
                return Some(("claude-cli", ClientKind::Manual));
            }
        }
    }

    // 2. Claude Desktop
    if low_name == "claude.exe" {
        let is_verified_desktop =
            slice_contains_seq(&comps, &["appdata", "local", "anthropicclaude"])
                || slice_contains_seq(&comps, &["appdata", "local", "programs", "claude"])
                || slice_contains_seq(&comps, &["appdata", "roaming", "claude"])
                || (comps
                    .first()
                    .is_some_and(|c| c.starts_with("program files"))
                    && comps.iter().any(|c| {
                        c == "claude"
                            || c == "anthropicclaude"
                            || c.starts_with("claude_")
                            || c.starts_with("anthropic.claude_")
                    }));
        if is_verified_desktop {
            return Some(("claude-desktop", ClientKind::Desktop));
        }
        return Some(("claude-desktop", ClientKind::Manual));
    }

    // 3. ChatGPT / Codex Desktop
    if matches!(low_name.as_str(), "chatgpt.exe" | "codex.exe") {
        let is_verified_desktop =
            slice_contains_seq(&comps, &["appdata", "local", "programs", "chatgpt"])
                || slice_contains_seq(&comps, &["appdata", "local", "openai", "chatgpt"])
                || slice_contains_seq(&comps, &["appdata", "local", "openai", "codex"])
                || (comps
                    .first()
                    .is_some_and(|c| c.starts_with("program files"))
                    && comps.iter().any(|c| {
                        c == "chatgpt"
                            || c == "codex"
                            || c.starts_with("openai.chatgpt")
                            || c.starts_with("openai.codex")
                    }));
        if is_verified_desktop {
            return Some(("chatgpt-desktop", ClientKind::Desktop));
        }
        return Some(("chatgpt-desktop", ClientKind::Manual));
    }

    None
}

fn load_tracked_descendants(path: &Path) -> Result<HashMap<u32, TrackedWinDescendant>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let raw = fs::read_to_string(path)?;
    let doc: DescendantsDoc = serde_json::from_str(strip_utf8_bom(&raw)).map_err(|_| {
        AppError::Update("Повреждён снимок дочерних процессов; применение отменено.".to_string())
    })?;
    if doc.version != 1 {
        return Err(AppError::Update(
            "Повреждён снимок дочерних процессов; применение отменено.".to_string(),
        ));
    }
    let mut map = HashMap::new();
    for item in doc.processes {
        if item.id == 0
            || !item.owner_sid.starts_with("S-1-")
            || DateTime::parse_from_rfc3339(&item.created_at).is_err()
            || map.insert(item.id, item).is_some()
        {
            return Err(AppError::Update(
                "Неполный снимок дочерних процессов; применение отменено.".to_string(),
            ));
        }
    }
    Ok(map)
}

fn collect_privacy_clients(
    table: &[WinProcRow],
    tracked: &HashMap<u32, TrackedWinDescendant>,
    owner_sid: &str,
    session_id: u32,
    keep_clients_open: bool,
    allow_reconnect: bool,
) -> Result<Vec<DetectedPrivacyClient>> {
    let mut out = Vec::new();
    for row in table {
        if row.session_id != session_id {
            continue;
        }
        let mut matched = classify_windows_privacy_process(row);
        if matched.is_none() {
            if let Some(tr) = tracked.get(&row.pid) {
                if row.created_iso.as_deref() == Some(tr.created_at.as_str())
                    && tr.owner_sid == owner_sid
                    && tr.session_id == session_id
                {
                    matched = Some(("client-descendant", ClientKind::Descendant));
                }
            }
        }
        let Some((cid, kind)) = matched else {
            continue;
        };
        if keep_clients_open
            && allow_reconnect
            && cid == "chatgpt-desktop"
            && kind == ClientKind::Desktop
        {
            continue;
        }
        let Some(proc_sid) = process_owner_sid(row.pid) else {
            return Err(AppError::UpdateDeferred(
                "Обновление отложено: не удалось проверить владельца процесса приложения; сигнал закрытия не отправлен."
                    .to_string(),
            ));
        };
        if proc_sid != owner_sid {
            continue;
        }
        let Some(ref created) = row.created_iso else {
            return Err(AppError::Update(
                "Не удалось проверить время создания процесса; применение отменено.".to_string(),
            ));
        };
        out.push(DetectedPrivacyClient {
            pid: row.pid,
            kind,
            exe_path: row.exe_path.clone(),
            created_iso: created.clone(),
        });
    }
    Ok(out)
}

fn post_close_to_process_windows(target_pid: u32) -> bool {
    struct Ctx {
        pid: u32,
        sent: bool,
    }
    unsafe extern "system" fn enum_cb(hwnd: *mut c_void, lparam: isize) -> i32 {
        let ctx = unsafe { &mut *(lparam as *mut Ctx) };
        let mut win_pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut win_pid) };
        if win_pid == ctx.pid && unsafe { IsWindowVisible(hwnd) } != 0 {
            let _ = unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
            ctx.sent = true;
        }
        1
    }
    let mut ctx = Ctx {
        pid: target_pid,
        sent: false,
    };
    unsafe { EnumWindows(Some(enum_cb), (&mut ctx as *mut Ctx) as isize) };
    ctx.sent
}

// --- Mutex Guard -------------------------------------------------------------

struct WinMutexGuard {
    handle: HANDLE,
}

impl Drop for WinMutexGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                ReleaseMutex(self.handle);
                CloseHandle(self.handle);
            }
        }
    }
}

// --- WindowsBackend ----------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WindowsBackend {
    pub reg_root: String,
    pub app_version_override: Option<String>,
    pub mock_session: Option<SessionState>,
}

impl Default for WindowsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsBackend {
    pub fn new() -> Self {
        Self {
            reg_root: DEFAULT_AMNEZIA_REG_ROOT.to_string(),
            app_version_override: None,
            mock_session: None,
        }
    }

    pub fn with_test_root(reg_root: impl Into<String>, app_version: impl Into<String>) -> Self {
        Self {
            reg_root: reg_root.into(),
            app_version_override: Some(app_version.into()),
            mock_session: Some(SessionState {
                gui_running: false,
                connected: false,
                auto_connect: false,
                server_index: 0,
            }),
        }
    }

    fn auto_connect_enabled(&self) -> bool {
        let mut auto_connect = false;
        let conf_w = to_wide(&self.conf_subkey());
        let mut conf_hk: HKEY = ptr::null_mut();
        if unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                conf_w.as_ptr(),
                0,
                KEY_READ,
                &mut conf_hk,
            )
        } == ERROR_SUCCESS
        {
            if let Some((vt, raw)) = reg_read_raw_value(conf_hk, "autoConnect") {
                auto_connect = match vt {
                    REG_SZ | REG_EXPAND_SZ => matches!(
                        decode_reg_sz_bytes(&raw)
                            .trim()
                            .to_ascii_lowercase()
                            .as_str(),
                        "true" | "1"
                    ),
                    REG_DWORD if raw.len() == 4 => {
                        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0
                    }
                    _ => false,
                };
            }
            unsafe { RegCloseKey(conf_hk) };
        }
        auto_connect
    }

    fn conf_subkey(&self) -> String {
        format!("{}\\Conf", self.reg_root)
    }

    fn servers_subkey(&self) -> String {
        format!("{}\\Servers", self.reg_root)
    }

    fn is_test_mode(&self) -> bool {
        self.app_version_override.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawRegEntry {
    present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reg_type: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data_b64: Option<String>,
    /// Совместимость со старым форматом снимка PowerShell v2 (`kind` + `value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<serde_json::Value>,
}

fn decode_reg_backup_entry(name: &str, entry: &RawRegEntry) -> Result<(u32, Vec<u8>)> {
    if let (Some(vt), Some(b64)) = (entry.reg_type, entry.data_b64.as_deref()) {
        let raw = B64
            .decode(b64)
            .map_err(|_| AppError::Update(format!("повреждён base64 в backup ({name})")))?;
        return Ok((vt, raw));
    }
    let Some(kind_str) = entry.kind.as_deref() else {
        return Err(AppError::Update(format!(
            "отсутствует reg_type/kind в backup ({name})"
        )));
    };
    let val = entry
        .value
        .as_ref()
        .ok_or_else(|| AppError::Update(format!("отсутствует value в backup ({name})")))?;
    match kind_str.to_ascii_lowercase().as_str() {
        "binary" => {
            let b64 = val
                .as_str()
                .ok_or_else(|| AppError::Update(format!("ожидалась строка base64 ({name})")))?;
            let raw = B64
                .decode(b64)
                .map_err(|_| AppError::Update(format!("повреждён base64 в v2 backup ({name})")))?;
            Ok((REG_BINARY, raw))
        }
        "dword" => {
            let n: u32 = match val {
                serde_json::Value::Number(num) => num
                    .as_u64()
                    .and_then(|u| u32::try_from(u).ok())
                    .ok_or_else(|| AppError::Update(format!("некорректный DWord ({name})")))?,
                serde_json::Value::String(s) => s
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| AppError::Update(format!("некорректный DWord ({name})")))?,
                _ => return Err(AppError::Update(format!("некорректный DWord ({name})"))),
            };
            Ok((REG_DWORD, n.to_le_bytes().to_vec()))
        }
        "qword" => {
            let n: u64 = match val {
                serde_json::Value::Number(num) => num
                    .as_u64()
                    .ok_or_else(|| AppError::Update(format!("некорректный QWord ({name})")))?,
                serde_json::Value::String(s) => s
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| AppError::Update(format!("некорректный QWord ({name})")))?,
                _ => return Err(AppError::Update(format!("некорректный QWord ({name})"))),
            };
            Ok((REG_QWORD, n.to_le_bytes().to_vec()))
        }
        "string" | "expandstring" => {
            let vt = if kind_str.eq_ignore_ascii_case("expandstring") {
                REG_EXPAND_SZ
            } else {
                REG_SZ
            };
            let s = val
                .as_str()
                .ok_or_else(|| AppError::Update(format!("ожидалась строка в backup ({name})")))?;
            let wide = to_wide(s);
            let bytes: Vec<u8> = wide.into_iter().flat_map(u16::to_le_bytes).collect();
            Ok((vt, bytes))
        }
        "multistring" => {
            let mut units: Vec<u16> = Vec::new();
            match val {
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        let s = item.as_str().ok_or_else(|| {
                            AppError::Update(format!("элемент MultiString не строка ({name})"))
                        })?;
                        units.extend(s.encode_utf16());
                        units.push(0);
                    }
                }
                // PowerShell 5.1 ConvertTo-Json сериализует массив из 1 строки как скалярную строку, а пустой — как `{}` / `null`.
                serde_json::Value::String(s) => {
                    units.extend(s.encode_utf16());
                    units.push(0);
                }
                serde_json::Value::Object(map) if map.is_empty() => {}
                serde_json::Value::Null => {}
                _ => {
                    return Err(AppError::Update(format!(
                        "ожидался массив или строка MultiString ({name})"
                    )));
                }
            }
            units.push(0);
            let bytes: Vec<u8> = units.into_iter().flat_map(u16::to_le_bytes).collect();
            Ok((REG_MULTI_SZ, bytes))
        }
        other => Err(AppError::Update(format!(
            "Неподдерживаемый Registry kind {other} в backup ({name})"
        ))),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawRegSnapshot {
    version: u32,
    values: BTreeMap<String, RawRegEntry>,
}

impl PlatformBackend for WindowsBackend {
    fn platform_name(&self) -> &'static str {
        "Windows"
    }

    fn default_list_url(&self, lite: bool) -> &'static str {
        if lite { LIST_LITE } else { LIST_FULL_DOMAINS }
    }

    fn uses_domain_compaction(&self) -> bool {
        true
    }

    fn default_local_subnets(&self) -> bool {
        true
    }

    fn default_state_dir(&self) -> PathBuf {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("AmneziaRouteSync")
    }

    fn managed_filename(&self) -> &'static str {
        "managed-entries.json"
    }

    fn journal_filename(&self) -> &'static str {
        ".registry-transaction.json"
    }

    fn acquire_lock(&self, state_dir: &Path) -> Result<Option<Box<dyn std::any::Any>>> {
        fs::create_dir_all(state_dir)?;
        let (mutex_name, user_sid_opt) = if self.is_test_mode() {
            let mut h = Sha256::new();
            h.update(self.reg_root.as_bytes());
            let tag = format!("{:x}", h.finalize());
            (
                format!("Local\\Amnezia-Split-Route-Sync-Test-{}", &tag[..16]),
                None,
            )
        } else {
            let (_, sid) = current_user_name_and_sid()?;
            (format!("Global\\Amnezia-Split-Route-Sync-{sid}"), Some(sid))
        };
        let name_w = to_wide(&mutex_name);

        // Явный DACL (SYSTEM + Administrators + текущий SID) и доступ SYNCHRONIZE | MUTEX_MODIFY_STATE,
        // чтобы процессы с разным UAC IL (HighestAvailable и LeastPrivilege) никогда не ловили Access Denied.
        let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();
        if let Some(ref sid) = user_sid_opt {
            let sddl = format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})");
            let sddl_w = to_wide(&sddl);
            let conv_ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd_ptr,
                    ptr::null_mut(),
                )
            };
            if conv_ok == 0 || sd_ptr.is_null() {
                let err = unsafe { GetLastError() };
                return Err(AppError::Update(format!(
                    "не удалось сформировать SDDL для mutex синхронизации ({err})"
                )));
            }
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: FALSE,
        };
        let sa_ptr = if sd_ptr.is_null() {
            ptr::null()
        } else {
            &sa as *const SECURITY_ATTRIBUTES
        };

        let handle =
            unsafe { CreateMutexExW(sa_ptr, name_w.as_ptr(), 0, SYNCHRONIZE | MUTEX_MODIFY_STATE) };
        let last_err = unsafe { GetLastError() };
        if !sd_ptr.is_null() {
            unsafe { LocalFree(sd_ptr) };
        }
        if handle.is_null() {
            if last_err == ERROR_ACCESS_DENIED {
                // Захвачен привилегированным экземпляром старой версии (v2 PowerShell с дефолтным DACL).
                return Ok(None);
            }
            return Err(AppError::Update(format!(
                "не удалось создать mutex синхронизации ({last_err})"
            )));
        }
        let wait = unsafe { WaitForSingleObject(handle, 5_000) };
        match wait {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Some(Box::new(WinMutexGuard { handle }))),
            WAIT_TIMEOUT => {
                unsafe { CloseHandle(handle) };
                Ok(None)
            }
            _ => {
                unsafe { CloseHandle(handle) };
                Err(AppError::Update(
                    "ошибка ожидания mutex синхронизации".to_string(),
                ))
            }
        }
    }

    fn verify_app_installed(&self) -> Result<String> {
        let version = if let Some(ref v) = self.app_version_override {
            v.clone()
        } else {
            let exe = find_amnezia_exe()?;
            read_pe_product_version(&exe)?
        };
        let major: u32 = version
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if major != 5 {
            return Err(AppError::Update(format!(
                "Поддерживается AmneziaVPN major 5, найдена версия {version}"
            )));
        }
        Ok(version)
    }

    fn warn_broken_ipv6(&self) {
        if self.is_test_mode() {
            return;
        }
        let mut buf_len: u32 = 32_768;
        let mut buf_u64 = vec![0u64; (buf_len as usize).div_ceil(8)];
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        for attempt in 0..3 {
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_INET6 as u32,
                    flags,
                    ptr::null(),
                    buf_u64.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut buf_len,
                )
            };
            if rc != ERROR_BUFFER_OVERFLOW || attempt == 2 {
                if rc != ERROR_SUCCESS {
                    return;
                }
                break;
            }
            buf_u64.resize((buf_len as usize).div_ceil(8), 0);
        }

        let mut tunnel_if_indices = HashMap::new();
        let mut native_aliases = Vec::new();
        let mut cur = buf_u64.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !cur.is_null() {
            let ad = unsafe { &*cur };
            if ad.OperStatus == IfOperStatusUp {
                let friendly = unsafe { wide_ptr_to_string(ad.FriendlyName) };
                let desc = unsafe { wide_ptr_to_string(ad.Description) };
                let ipv6_idx = ad.Ipv6IfIndex;
                let is_amnezia = format!("{friendly} {desc}")
                    .to_ascii_lowercase()
                    .contains("amnezia");
                if is_amnezia {
                    tunnel_if_indices.insert(ipv6_idx, friendly);
                } else {
                    let mut uni = ad.FirstUnicastAddress;
                    while !uni.is_null() {
                        let u_ref = unsafe { &*uni };
                        if !u_ref.Address.lpSockaddr.is_null() {
                            let sa = unsafe { &*u_ref.Address.lpSockaddr };
                            if sa.sa_family == AF_INET6 {
                                let sin6 =
                                    unsafe { &*(u_ref.Address.lpSockaddr.cast::<SOCKADDR_IN6>()) };
                                let bytes = unsafe { sin6.sin6_addr.u.Byte };
                                // 2000::/3 -> first byte 0x20..=0x3f
                                if (bytes[0] & 0xe0) == 0x20 {
                                    native_aliases.push(friendly.clone());
                                    break;
                                }
                            }
                        }
                        uni = u_ref.Next;
                    }
                }
            }
            cur = ad.Next;
        }
        if tunnel_if_indices.is_empty() || native_aliases.is_empty() {
            return;
        }

        let Ok(probe_ip) = IPV6_PROBE_HOST.parse::<Ipv6Addr>() else {
            return;
        };
        let mut dest: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        dest.Ipv6.sin6_family = AF_INET6;
        dest.Ipv6.sin6_addr.u.Byte = probe_ip.octets();

        let mut best_route: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        let mut best_src: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            GetBestRoute2(
                ptr::null(),
                0,
                ptr::null(),
                &dest,
                0,
                &mut best_route,
                &mut best_src,
            )
        };
        if rc != ERROR_SUCCESS {
            return;
        }
        let Some(tun_alias) = tunnel_if_indices.get(&best_route.InterfaceIndex) else {
            return;
        };

        let target = SocketAddr::V6(SocketAddrV6::new(probe_ip, IPV6_PROBE_PORT, 0, 0));
        if TcpStream::connect_timeout(&target, Duration::from_secs(4)).is_ok() {
            return;
        }

        println!(
            "ВНИМАНИЕ: контрольное IPv6-соединение через туннель ({tun_alias}) не установилось: [{IPV6_PROBE_HOST}]:{IPV6_PROBE_PORT}.\n  Список RU Direct исключает только IPv4. Если сайты с AAAA зависают, временно отключите IPv6 на физическом адаптере:\n    Disable-NetAdapterBinding -Name \"{}\" -ComponentID ms_tcpip6",
            native_aliases[0]
        );
    }

    fn read_routing_state(&self) -> Result<RoutingState> {
        let sub_w = to_wide(&self.conf_subkey());
        let mut hkey: HKEY = ptr::null_mut();
        let rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(RoutingState {
                sites: BTreeMap::new(),
                mode: None,
                enabled: None,
            });
        }
        if rc != ERROR_SUCCESS {
            return Err(AppError::Update(format!(
                "не удалось открыть ключ реестра {}: код {rc}",
                self.conf_subkey()
            )));
        }

        let read_res = (|| -> Result<RoutingState> {
            let sites = match reg_read_raw_value_checked(hkey, "ExceptSites")? {
                None => BTreeMap::new(),
                Some((REG_BINARY, raw)) => decode_windows_registry_variant(&raw)?,
                Some((other, _)) => {
                    return Err(AppError::Update(format!(
                        "Conf\\ExceptSites имеет неожиданный тип Registry ({other})"
                    )));
                }
            };
            let mode =
                reg_read_raw_value_checked(hkey, "routeMode")?.and_then(|(vt, raw)| match vt {
                    REG_DWORD if raw.len() == 4 => {
                        Some(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
                    }
                    REG_SZ | REG_EXPAND_SZ => decode_reg_sz_bytes(&raw).trim().parse::<i32>().ok(),
                    _ => None,
                });
            let enabled = reg_read_raw_value_checked(hkey, "sitesSplitTunnelingEnabled")?.and_then(
                |(vt, raw)| match vt {
                    REG_SZ | REG_EXPAND_SZ => {
                        match decode_reg_sz_bytes(&raw)
                            .trim()
                            .to_ascii_lowercase()
                            .as_str()
                        {
                            "true" | "1" => Some(true),
                            "false" | "0" => Some(false),
                            _ => None,
                        }
                    }
                    REG_DWORD if raw.len() == 4 => {
                        Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0)
                    }
                    _ => None,
                },
            );
            Ok(RoutingState {
                sites,
                mode,
                enabled,
            })
        })();
        unsafe { RegCloseKey(hkey) };
        read_res
    }

    fn snapshot_raw_settings(&self) -> Result<serde_json::Value> {
        let sub_w = to_wide(&self.conf_subkey());
        let mut hkey: HKEY = ptr::null_mut();
        let rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        let opened = if rc == ERROR_SUCCESS {
            Some(hkey)
        } else if rc == ERROR_FILE_NOT_FOUND {
            None
        } else {
            return Err(AppError::Update(format!(
                "не удалось прочитать снимок реестра {}: код {rc}",
                self.conf_subkey()
            )));
        };

        let mut values = BTreeMap::new();
        let snap_res = (|| -> Result<()> {
            for name in ROUTING_VALUE_NAMES {
                if let Some(hk) = opened {
                    if let Some((vt, raw)) = reg_read_raw_value_checked(hk, name)? {
                        if !matches!(
                            vt,
                            REG_BINARY
                                | REG_DWORD
                                | REG_QWORD
                                | REG_SZ
                                | REG_EXPAND_SZ
                                | REG_MULTI_SZ
                        ) {
                            return Err(AppError::Update(format!(
                                "Неподдерживаемый Registry type {vt} для {name}"
                            )));
                        }
                        values.insert(
                            name.to_string(),
                            RawRegEntry {
                                present: true,
                                reg_type: Some(vt),
                                data_b64: Some(B64.encode(&raw)),
                                kind: None,
                                value: None,
                            },
                        );
                        continue;
                    }
                }
                values.insert(
                    name.to_string(),
                    RawRegEntry {
                        present: false,
                        reg_type: None,
                        data_b64: None,
                        kind: None,
                        value: None,
                    },
                );
            }
            Ok(())
        })();
        if let Some(hk) = opened {
            unsafe { RegCloseKey(hk) };
        }
        snap_res?;
        Ok(serde_json::to_value(RawRegSnapshot { version: 1, values })?)
    }

    fn protected_servers_hash(&self) -> Result<String> {
        let mut hasher = Sha256::new();
        hash_registry_tree(HKEY_CURRENT_USER, &self.servers_subkey(), &mut hasher);
        Ok(format!("{:x}", hasher.finalize()))
    }

    fn write_and_verify_routing_state(&self, desired: &RoutingState, pre_hash: &str) -> Result<()> {
        let encoded_sites = encode_windows_registry_variant(&desired.sites)?;
        let mode_dword = desired.mode.unwrap_or(ROUTE_MODE_VPN_ALL_EXCEPT_SITES) as u32;
        let enabled_str = if desired.enabled.unwrap_or(true) {
            "true"
        } else {
            "false"
        };
        let enabled_w = to_wide(enabled_str);
        let enabled_bytes: Vec<u8> = enabled_w.iter().flat_map(|u| u.to_le_bytes()).collect();

        let sub_w = to_wide(&self.conf_subkey());
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_WRITE | KEY_QUERY_VALUE,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(AppError::Update(format!(
                "RegCreateKeyExW({}) завершился ошибкой {rc}",
                self.conf_subkey()
            )));
        }

        let write_res = (|| -> Result<()> {
            let ex_w = to_wide("ExceptSites");
            let rc1 = unsafe {
                RegSetValueExW(
                    hkey,
                    ex_w.as_ptr(),
                    0,
                    REG_BINARY,
                    encoded_sites.as_ptr(),
                    encoded_sites.len() as u32,
                )
            };
            if rc1 != ERROR_SUCCESS {
                return Err(AppError::Update(format!(
                    "ошибка записи ExceptSites: {rc1}"
                )));
            }

            let rm_w = to_wide("routeMode");
            let rm_bytes = mode_dword.to_le_bytes();
            let rc2 = unsafe {
                RegSetValueExW(
                    hkey,
                    rm_w.as_ptr(),
                    0,
                    REG_DWORD,
                    rm_bytes.as_ptr(),
                    rm_bytes.len() as u32,
                )
            };
            if rc2 != ERROR_SUCCESS {
                return Err(AppError::Update(format!("ошибка записи routeMode: {rc2}")));
            }

            let en_w = to_wide("sitesSplitTunnelingEnabled");
            let rc3 = unsafe {
                RegSetValueExW(
                    hkey,
                    en_w.as_ptr(),
                    0,
                    REG_SZ,
                    enabled_bytes.as_ptr(),
                    enabled_bytes.len() as u32,
                )
            };
            if rc3 != ERROR_SUCCESS {
                return Err(AppError::Update(format!(
                    "ошибка записи sitesSplitTunnelingEnabled: {rc3}"
                )));
            }

            let _ = unsafe { RegFlushKey(hkey) };
            Ok(())
        })();
        unsafe { RegCloseKey(hkey) };
        write_res?;

        let verified = self.read_routing_state()?;
        let expected = RoutingState {
            sites: desired.sites.clone(),
            mode: Some(desired.mode.unwrap_or(ROUTE_MODE_VPN_ALL_EXCEPT_SITES)),
            enabled: Some(desired.enabled.unwrap_or(true)),
        };
        if verified != expected {
            return Err(AppError::Update(
                "Read-back Conf\\ExceptSites не совпал с записанным состоянием".to_string(),
            ));
        }
        if self.protected_servers_hash()? != pre_hash {
            return Err(AppError::Update(
                "Запись реестра затронула защищённую ветку Servers".to_string(),
            ));
        }
        Ok(())
    }

    fn restore_raw_settings(&self, snapshot: &serde_json::Value, pre_hash: &str) -> Result<()> {
        let snap: RawRegSnapshot = serde_json::from_value(snapshot.clone()).map_err(|_| {
            AppError::Update("Неизвестная версия routing Registry backup".to_string())
        })?;
        if snap.version != 1 || snap.values.len() != ROUTING_VALUE_NAMES.len() {
            return Err(AppError::Update(
                "Routing Registry backup имеет неожиданные поля".to_string(),
            ));
        }
        // Полностью декодируем план восстановления до открытия ключа реестра на запись.
        type RegRestorePlanItem = (&'static str, Option<(u32, Vec<u8>)>);
        let mut plan: Vec<RegRestorePlanItem> = Vec::with_capacity(ROUTING_VALUE_NAMES.len());
        for name in ROUTING_VALUE_NAMES {
            let entry = snap.values.get(name).ok_or_else(|| {
                AppError::Update("Routing Registry backup имеет неожиданные поля".to_string())
            })?;
            if entry.present {
                let decoded = decode_reg_backup_entry(name, entry)?;
                plan.push((name, Some(decoded)));
            } else {
                plan.push((name, None));
            }
        }

        let sub_w = to_wide(&self.conf_subkey());
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(AppError::Update(format!(
                "не удалось открыть реестр для отката: {rc}"
            )));
        }

        let restore_res = (|| -> Result<()> {
            for (name, target_opt) in &plan {
                let name_w = to_wide(name);
                match target_opt {
                    None => {
                        let rc_del = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
                        if rc_del != ERROR_SUCCESS && rc_del != ERROR_FILE_NOT_FOUND {
                            return Err(AppError::Update(format!(
                                "ошибка удаления {name} при откате: {rc_del}"
                            )));
                        }
                    }
                    Some((vt, raw)) => {
                        let rc_set = unsafe {
                            RegSetValueExW(
                                hkey,
                                name_w.as_ptr(),
                                0,
                                *vt,
                                if raw.is_empty() {
                                    ptr::null()
                                } else {
                                    raw.as_ptr()
                                },
                                raw.len() as u32,
                            )
                        };
                        if rc_set != ERROR_SUCCESS {
                            return Err(AppError::Update(format!(
                                "ошибка восстановления {name}: {rc_set}"
                            )));
                        }
                    }
                }
            }
            let _ = unsafe { RegFlushKey(hkey) };
            for (name, target_opt) in &plan {
                let actual = reg_read_raw_value_checked(hkey, name)?;
                if &actual != target_opt {
                    return Err(AppError::Update(format!(
                        "read-back после отката не совпал для {name}"
                    )));
                }
            }
            Ok(())
        })();
        unsafe { RegCloseKey(hkey) };
        restore_res?;

        if self.protected_servers_hash()? != pre_hash {
            return Err(AppError::Update(
                "Rollback реестра изменил защищённую ветку Servers".to_string(),
            ));
        }
        Ok(())
    }

    fn inspect_session(&self, server_index_override: i32) -> Result<SessionState> {
        if let Some(ref mock) = self.mock_session {
            let mut s = mock.clone();
            if server_index_override >= 0 {
                s.server_index = server_index_override;
            }
            return Ok(s);
        }

        let auto_connect = self.auto_connect_enabled();
        let mut selected_index = server_index_override;
        if selected_index < 0 {
            let srv_w = to_wide(&self.servers_subkey());
            let mut srv_hk: HKEY = ptr::null_mut();
            if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, srv_w.as_ptr(), 0, KEY_READ, &mut srv_hk) }
                == ERROR_SUCCESS
            {
                let has_default_id = reg_read_raw_value(srv_hk, "defaultServerId")
                    .is_some_and(|(_, raw)| !decode_reg_sz_bytes(&raw).trim().is_empty());
                if !has_default_id {
                    if let Some((vt, raw)) = reg_read_raw_value(srv_hk, "defaultServerIndex") {
                        let parsed = match vt {
                            REG_DWORD if raw.len() == 4 => {
                                Some(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
                            }
                            REG_SZ | REG_EXPAND_SZ => {
                                decode_reg_sz_bytes(&raw).trim().parse::<i32>().ok()
                            }
                            _ => None,
                        };
                        if let Some(idx) = parsed.filter(|&i| i >= 0) {
                            selected_index = idx;
                        }
                    }
                }
                unsafe { RegCloseKey(srv_hk) };
            }
        }

        Ok(SessionState {
            gui_running: is_amnezia_gui_running_in_current_session(),
            connected: is_tunnel_running(),
            auto_connect,
            server_index: selected_index,
        })
    }

    fn validate_session_for_mutation(
        &self,
        session: &SessionState,
        no_restart: bool,
    ) -> Result<()> {
        if no_restart && (session.gui_running || session.connected) {
            return Err(AppError::Update(
                "Указан --no-restart, но AmneziaVPN запущена: закройте её и отключите VPN."
                    .to_string(),
            ));
        }
        if session.connected && !self.is_test_mode() && !is_elevated() {
            return Err(AppError::Update(
                "AmneziaVPN подключена, а процесс запущен без прав администратора. Используйте задачу из install или отключите VPN вручную."
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn close_privacy_clients(
        &self,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()> {
        if self.is_test_mode() {
            return Ok(());
        }
        if keep_clients_open && allow_reconnect {
            eprintln!(
                "ПРЕДУПРЕЖДЕНИЕ: разово разрешено оставить Codex/ChatGPT открытым. До восстановления VPN его трафик может идти напрямую."
            );
        }

        let (_, owner_sid) = current_user_name_and_sid()?;
        let session_id = current_session_id();
        let tracking_path = state_dir.join(CLIENT_DESCENDANTS_FILE);
        let mut tracked = load_tracked_descendants(&tracking_path)?;
        let table = snapshot_win_processes();
        let clients = collect_privacy_clients(
            &table,
            &tracked,
            &owner_sid,
            session_id,
            keep_clients_open,
            allow_reconnect,
        )?;

        if !clients.is_empty() {
            let by_pid: HashMap<u32, &WinProcRow> = table.iter().map(|r| (r.pid, r)).collect();
            let client_pids: HashSet<u32> = clients.iter().map(|c| c.pid).collect();
            let mut ancestor = unsafe { GetCurrentProcessId() };
            if !by_pid.contains_key(&ancestor) {
                return Err(AppError::UpdateDeferred(
                    "Обновление отложено: не удалось проверить происхождение обновлятора; приложения не закрыты."
                        .to_string(),
                ));
            }
            let mut visited = HashSet::new();
            while ancestor > 0 {
                let Some(row) = by_pid.get(&ancestor) else {
                    break;
                };
                if !visited.insert(ancestor) {
                    return Err(AppError::Update(
                        "Цикл в дереве процессов: применение отменено.".to_string(),
                    ));
                }
                if client_pids.contains(&ancestor) {
                    return Err(AppError::UpdateDeferred(
                        "Обновление отложено: обновлятор запущен из Claude или ChatGPT/Codex. Запустите обслуживание отдельно; приложения не закрыты."
                            .to_string(),
                    ));
                }
                ancestor = row.ppid;
            }
        }

        if clients.iter().any(|c| c.kind != ClientKind::Desktop) {
            return Err(AppError::UpdateDeferred(
                "Обновление отложено: сначала завершите Claude CLI, оставшиеся дочерние процессы и приложения с неизвестным путём установки. Остальные приложения не закрыты; принудительное завершение не используется."
                    .to_string(),
            ));
        }

        // Обновляем и сохраняем список дочерних процессов до отправки WM_CLOSE
        let by_pid: HashMap<u32, &WinProcRow> = table.iter().map(|r| (r.pid, r)).collect();
        tracked.retain(|pid, item| {
            by_pid
                .get(pid)
                .and_then(|r| r.created_iso.as_deref())
                .is_some_and(|c| c == item.created_at)
        });
        let mut parents: HashSet<u32> = clients.iter().map(|c| c.pid).collect();
        loop {
            let mut added = false;
            for row in &table {
                if parents.contains(&row.ppid)
                    && !parents.contains(&row.pid)
                    && row.session_id == session_id
                    && process_owner_sid(row.pid).as_deref() == Some(owner_sid.as_str())
                {
                    if let Some(ref created) = row.created_iso {
                        parents.insert(row.pid);
                        tracked.insert(
                            row.pid,
                            TrackedWinDescendant {
                                id: row.pid,
                                created_at: created.clone(),
                                owner_sid: owner_sid.clone(),
                                session_id,
                            },
                        );
                        added = true;
                    }
                }
            }
            if !added {
                break;
            }
        }
        if !tracked.is_empty() {
            let doc = DescendantsDoc {
                version: 1,
                processes: tracked.values().cloned().collect(),
            };
            atomic_write_private(&tracking_path, &json_bytes(&doc)?)?;
        }

        for client in &clients {
            // Повторно проверяем идентичность процесса прямо перед отправкой WM_CLOSE
            let (cur_path, cur_created) = query_process_details(client.pid);
            let cur_sess = process_session_id(client.pid);
            let cur_sid = process_owner_sid(client.pid);
            if cur_sess != Some(session_id)
                || cur_sid.as_deref() != Some(owner_sid.as_str())
                || cur_created.as_deref() != Some(client.created_iso.as_str())
                || cur_path != client.exe_path
            {
                continue;
            }
            let _ = post_close_to_process_windows(client.pid);
        }

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if self
                .assert_privacy_clients_stopped(state_dir, keep_clients_open, allow_reconnect)
                .is_ok()
            {
                let _ = fs::remove_file(&tracking_path);
                return Ok(());
            }
            if Instant::now() >= deadline {
                return self.assert_privacy_clients_stopped(
                    state_dir,
                    keep_clients_open,
                    allow_reconnect,
                );
            }
            thread::sleep(Duration::from_millis(250));
        }
    }

    fn assert_privacy_clients_stopped(
        &self,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()> {
        if self.is_test_mode() {
            return Ok(());
        }
        let (_, owner_sid) = current_user_name_and_sid()?;
        let session_id = current_session_id();
        let tracked = load_tracked_descendants(&state_dir.join(CLIENT_DESCENDANTS_FILE))?;
        let table = snapshot_win_processes();
        let clients = collect_privacy_clients(
            &table,
            &tracked,
            &owner_sid,
            session_id,
            keep_clients_open,
            allow_reconnect,
        )?;
        if !clients.is_empty() {
            return Err(AppError::UpdateDeferred(
                "Обновление отложено: Claude или ChatGPT/Codex ещё работают либо запустились снова. Закройте приложения и Claude CLI; принудительное завершение не используется."
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn assert_amnezia_stopped(
        &self,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()> {
        if self.is_test_mode() {
            return Ok(());
        }
        self.assert_privacy_clients_stopped(state_dir, keep_clients_open, allow_reconnect)?;
        if is_amnezia_gui_running_in_current_session() || is_tunnel_running() {
            return Err(AppError::UpdateDeferred(
                "Обновление отложено: Amnezia запустилась или подключилась после проверки. Безопасное применение настроек не подтверждено; работающая Amnezia не отключается."
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn stop_amnezia(
        &self,
        session: &SessionState,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()> {
        if !allow_reconnect {
            return Err(AppError::UpdateDeferred(
                "Обновление отложено: остановка GUI, туннеля или службы Amnezia требует разового --allow-vpn-reconnect."
                    .to_string(),
            ));
        }
        if self.is_test_mode() {
            return Ok(());
        }
        self.assert_privacy_clients_stopped(state_dir, keep_clients_open, allow_reconnect)?;

        let gui_pids = gui_pids_in_current_session();
        if !gui_pids.is_empty() {
            for (pid, _) in &gui_pids {
                let _ = post_close_to_process_windows(*pid);
            }
            let close_deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < close_deadline && is_amnezia_gui_running_in_current_session() {
                thread::sleep(Duration::from_millis(250));
            }
            for (pid, _) in gui_pids_in_current_session() {
                let h = unsafe { OpenProcess(PROCESS_TERMINATE, FALSE, pid) };
                if !h.is_null() {
                    let _ = unsafe { TerminateProcess(h, 0) };
                    unsafe { CloseHandle(h) };
                }
            }
            let kill_deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < kill_deadline && is_amnezia_gui_running_in_current_session() {
                thread::sleep(Duration::from_millis(250));
            }
            if is_amnezia_gui_running_in_current_session() {
                return Err(AppError::Update(
                    "AmneziaVPN не завершилась за 25 секунд; Registry не изменён.".to_string(),
                ));
            }
            // Qt сбрасывает QSettings в реестр при выходе процесса.
            thread::sleep(Duration::from_millis(750));
        }

        if session.connected || is_tunnel_running() {
            let _ = request_daemon_disconnect();
            let pipe_deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < pipe_deadline && is_tunnel_running() {
                thread::sleep(Duration::from_millis(250));
            }
            if is_tunnel_running() {
                stop_windows_service_hard(TUNNEL_SERVICE_NAME, Duration::from_secs(20))?;
                let tun_deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < tun_deadline && is_tunnel_running() {
                    thread::sleep(Duration::from_millis(500));
                }
            }
            if is_tunnel_running() {
                stop_windows_service_hard(DAEMON_SERVICE_NAME, Duration::from_secs(20))?;
                let d_deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < d_deadline && is_tunnel_running() {
                    thread::sleep(Duration::from_millis(500));
                }
            }
            if is_tunnel_running() {
                return Err(AppError::Update(
                    "Туннель Amnezia остался активен после остановки службы; список не применён."
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    fn restore_amnezia(&self, session: &SessionState) -> Result<()> {
        if self.is_test_mode() {
            return Ok(());
        }
        if session.connected {
            start_windows_service(DAEMON_SERVICE_NAME, Duration::from_secs(30))?;
        }
        if !session.gui_running && !session.connected {
            return Ok(());
        }

        let exe = find_amnezia_exe()?;
        let mut args: Vec<String> = Vec::new();
        if session.connected && !session.auto_connect {
            if session.server_index >= 0 {
                args.push("--connect".to_string());
                args.push(session.server_index.to_string());
            } else {
                args.push("--autostart".to_string());
            }
        } else if session.connected {
            args.push("--autostart".to_string());
        }

        if !is_amnezia_gui_running_in_current_session() {
            launch_amnezia_gui_uipi_safe(&exe, &args)?;
        }

        let gui_deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < gui_deadline && !is_amnezia_gui_running_in_current_session() {
            thread::sleep(Duration::from_millis(250));
        }
        if !is_amnezia_gui_running_in_current_session() {
            return Err(AppError::Update(
                "настройки записаны, но процесс AmneziaVPN не появился".to_string(),
            ));
        }
        if !session.connected {
            return Ok(());
        }

        let tun_deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < tun_deadline && !is_tunnel_ready() {
            thread::sleep(Duration::from_millis(500));
        }
        if !is_tunnel_ready() {
            return Err(AppError::Update(
                "Туннель не поднялся за 60 секунд; journal сохранён. Подключите AmneziaVPN и повторите обновление."
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn notify_deferred(&self, import_path: &Path) {
        println!(
            "Для ручного импорта на лету подготовлен файл: {}",
            import_path.display()
        );
    }
}

fn launch_amnezia_gui_uipi_safe(exe_path: &Path, args: &[String]) -> Result<()> {
    for a in args {
        if a.contains(['"', '\r', '\n']) {
            return Err(AppError::Update(
                "Недопустимый аргумент запуска AmneziaVPN.".to_string(),
            ));
        }
    }
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let cmd_exe = Path::new(&sys_root).join("System32").join("cmd.exe");

    let mut cmd_args = format!("/c start \"\" /min \"{}\"", exe_path.display());
    if !args.is_empty() {
        cmd_args.push(' ');
        cmd_args.push_str(&args.join(" "));
    }

    if !is_elevated() {
        Command::new(&cmd_exe)
            .raw_arg(&cmd_args)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        return Ok(());
    }

    // Запускаем через разовую задачу с LeastPrivilege, чтобы окно в трее не блокировалось UIPI.
    let (user_name, _) = current_user_name_and_sid()?;
    let temp_task = format!("Amnezia-Route-Sync-Launch-{}", std::process::id());
    let xml_escaped_user = xml_escape(&user_name);
    let xml_escaped_cmd = xml_escape(&cmd_exe.to_string_lossy());
    let xml_escaped_args = xml_escape(&cmd_args);

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
         <Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
           <Principals>\n\
             <Principal id=\"Author\">\n\
               <UserId>{xml_escaped_user}</UserId>\n\
               <LogonType>InteractiveToken</LogonType>\n\
               <RunLevel>LeastPrivilege</RunLevel>\n\
             </Principal>\n\
           </Principals>\n\
           <Settings>\n\
             <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
             <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
             <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>\n\
           </Settings>\n\
           <Actions Context=\"Author\">\n\
             <Exec>\n\
               <Command>{xml_escaped_cmd}</Command>\n\
               <Arguments>{xml_escaped_args}</Arguments>\n\
             </Exec>\n\
           </Actions>\n\
         </Task>"
    );

    register_scheduled_task_xml(&temp_task, &xml)?;
    let run_out = Command::new("schtasks.exe")
        .args(["/Run", "/TN", &temp_task])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let Ok(ref out) = run_out {
        if !out.status.success() {
            let _ = delete_scheduled_task(&temp_task);
            return Err(AppError::Update(format!(
                "Не удалось запустить задачу старта AmneziaVPN: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    } else if let Err(err) = run_out {
        let _ = delete_scheduled_task(&temp_task);
        return Err(AppError::Io(err));
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && !is_amnezia_gui_running_in_current_session() {
        thread::sleep(Duration::from_millis(250));
    }
    let _ = delete_scheduled_task(&temp_task);
    if !is_amnezia_gui_running_in_current_session() {
        return Err(AppError::Update(
            "Задача LeastPrivilege завершилась, но окно AmneziaVPN не появилось за 20 с."
                .to_string(),
        ));
    }
    Ok(())
}

// --- Windows SMB Multichannel (CIM / SmbShare driver configuration) ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SmbMultichannelState {
    server: bool,
    client: bool,
}

fn powershell_exe_path() -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    Path::new(&sys_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

pub fn run_smb_status(state_dir: &Path) -> Result<()> {
    let out = Command::new(powershell_exe_path())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$s = (Get-SmbServerConfiguration -ErrorAction Stop).EnableMultiChannel; $c = (Get-SmbClientConfiguration -ErrorAction Stop).EnableMultiChannel; Write-Output (\"server=\" + [bool]$s + \";client=\" + [bool]$c)",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !out.status.success() {
        return Err(AppError::Update(format!(
            "не удалось прочитать конфигурацию SMB multichannel: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    println!(
        "SMB multichannel: {}",
        String::from_utf8_lossy(&out.stdout).trim()
    );
    let saved = state_dir.join(SMB_STATE_FILE);
    if saved.is_file() {
        println!(
            "Сохранённое исходное состояние ({}): {}",
            saved.display(),
            fs::read_to_string(&saved)?.trim()
        );
    }
    Ok(())
}

pub fn run_smb_disable(state_dir: &Path) -> Result<()> {
    ensure_elevated("Для отключения SMB multichannel нужны права администратора.")?;
    fs::create_dir_all(state_dir)?;
    let saved_path = state_dir.join(SMB_STATE_FILE);

    if !saved_path.is_file() {
        let query = Command::new(powershell_exe_path())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "@{ server = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableMultiChannel; client = [bool](Get-SmbClientConfiguration -ErrorAction Stop).EnableMultiChannel } | ConvertTo-Json -Compress",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if !query.status.success() {
            return Err(AppError::Update(format!(
                "не удалось опросить SMB multichannel: {}",
                String::from_utf8_lossy(&query.stderr).trim()
            )));
        }
        let state: SmbMultichannelState = serde_json::from_slice(&query.stdout).map_err(|e| {
            AppError::Update(format!("некорректный ответ Get-Smb*Configuration: {e}"))
        })?;
        atomic_write_private(&saved_path, &json_bytes(&state)?)?;
    }

    let apply = Command::new(powershell_exe_path())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$origSrv = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableMultiChannel; Set-SmbServerConfiguration -EnableMultiChannel $false -Force -ErrorAction Stop; try { Set-SmbClientConfiguration -EnableMultiChannel $false -Force -ErrorAction Stop } catch { Set-SmbServerConfiguration -EnableMultiChannel $origSrv -Force -ErrorAction SilentlyContinue; throw }; if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableMultiChannel -or (Get-SmbClientConfiguration -ErrorAction Stop).EnableMultiChannel) { throw 'SMB multichannel read-back still enabled' }",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !apply.status.success() {
        return Err(AppError::Update(format!(
            "Set-Smb*Configuration завершился ошибкой: {}",
            String::from_utf8_lossy(&apply.stderr).trim()
        )));
    }
    println!("SMB multichannel выключен: общие папки локальной сети не уходят в туннель Amnezia.");
    Ok(())
}

pub fn run_smb_restore(state_dir: &Path) -> Result<()> {
    let saved_path = state_dir.join(SMB_STATE_FILE);
    if !saved_path.is_file() {
        return Ok(());
    }
    ensure_elevated("Для восстановления SMB multichannel нужны права администратора.")?;
    let raw = fs::read_to_string(&saved_path)?;
    let state: SmbMultichannelState = serde_json::from_str(strip_utf8_bom(&raw))?;
    let srv_lit = if state.server { "$true" } else { "$false" };
    let cli_lit = if state.client { "$true" } else { "$false" };
    let cmd = format!(
        "Set-SmbServerConfiguration -EnableMultiChannel {srv_lit} -Force -ErrorAction Stop; Set-SmbClientConfiguration -EnableMultiChannel {cli_lit} -Force -ErrorAction Stop; if (([bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableMultiChannel -ne {srv_lit}) -or ([bool](Get-SmbClientConfiguration -ErrorAction Stop).EnableMultiChannel -ne {cli_lit})) {{ throw 'SMB multichannel restore read-back mismatch' }}"
    );
    let out = Command::new(powershell_exe_path())
        .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !out.status.success() {
        return Err(AppError::Update(format!(
            "прежний SMB multichannel не восстановлен: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    crate::sync::remove_file_if_exists(&saved_path)?;
    Ok(())
}

// --- Windows Installer / Uninstaller / Status --------------------------------

fn build_sync_task_xml(
    user_name: &str,
    exe_path: &Path,
    working_dir: &Path,
    sync_opts: &SyncOptions,
    daily_fast_schedule: bool,
) -> String {
    let mut args = vec![
        "sync".to_string(),
        "--dns-cache-hours".to_string(),
        sync_opts.dns_cache_hours.to_string(),
    ];
    args.push(if sync_opts.lite { "--lite" } else { "--full" }.to_string());
    if sync_opts.youtube_ingest_direct {
        args.push("--youtube-ingest-direct".to_string());
    }
    if sync_opts.replace_all {
        args.push("--replace-all".to_string());
    }
    if sync_opts.no_local_subnets {
        args.push("--no-local-subnets".to_string());
    }
    if let Some(ref src) = sync_opts.source {
        args.push("--source".to_string());
        args.push(format!("\"{src}\""));
    }
    if let Some(ref sd) = sync_opts.state_dir {
        args.push("--state-dir".to_string());
        args.push(format!("\"{}\"", sd.display()));
    }
    if sync_opts.server_index >= 0 {
        args.push("--server-index".to_string());
        args.push(sync_opts.server_index.to_string());
    }

    let user_escaped = xml_escape(user_name);
    let cmd_escaped = xml_escape(&exe_path.to_string_lossy());
    let dir_escaped = xml_escape(&working_dir.to_string_lossy());
    let args_escaped = xml_escape(&args.join(" "));

    let trigger_xml = if daily_fast_schedule {
        "<CalendarTrigger>\n\
           <StartBoundary>2026-01-01T07:30:00</StartBoundary>\n\
           <Enabled>true</Enabled>\n\
           <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>\n\
         </CalendarTrigger>"
    } else {
        "<CalendarTrigger>\n\
           <StartBoundary>2026-01-04T12:00:00</StartBoundary>\n\
           <Enabled>true</Enabled>\n\
           <ScheduleByWeek>\n\
             <DaysOfWeek><Sunday /></DaysOfWeek>\n\
             <WeeksInterval>1</WeeksInterval>\n\
           </ScheduleByWeek>\n\
         </CalendarTrigger>"
    };

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
         <Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
           <RegistrationInfo>\n\
             <Description>Amnezia Route Sync: обновление списка RU Direct в split tunneling AmneziaVPN</Description>\n\
           </RegistrationInfo>\n\
           <Triggers>\n\
             {trigger_xml}\n\
           </Triggers>\n\
           <Principals>\n\
             <Principal id=\"Author\">\n\
               <UserId>{user_escaped}</UserId>\n\
               <LogonType>InteractiveToken</LogonType>\n\
               <RunLevel>HighestAvailable</RunLevel>\n\
             </Principal>\n\
           </Principals>\n\
           <Settings>\n\
             <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n\
             <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
             <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
             <StartWhenAvailable>true</StartWhenAvailable>\n\
             <Hidden>true</Hidden>\n\
             <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>\n\
             <RestartOnFailure><Interval>PT5M</Interval><Count>3</Count></RestartOnFailure>\n\
           </Settings>\n\
           <Actions Context=\"Author\">\n\
             <Exec>\n\
               <Command>{cmd_escaped}</Command>\n\
               <Arguments>{args_escaped}</Arguments>\n\
               <WorkingDirectory>{dir_escaped}</WorkingDirectory>\n\
             </Exec>\n\
           </Actions>\n\
         </Task>"
    )
}

pub fn run_install(sync_opts: &SyncOptions, daily_fast_schedule: bool) -> Result<()> {
    let (user_name, sid) = current_user_name_and_sid()?;
    if sid == "S-1-5-18" {
        return Err(AppError::Update(
            "Installer нельзя запускать от SYSTEM: настройки лежат в HKCU пользователя."
                .to_string(),
        ));
    }
    ensure_elevated(
        "Запустите установку от имени администратора: без этого задача не сможет управлять службой AmneziaVPN-service.",
    )?;

    let backend = WindowsBackend::new();
    backend.verify_app_installed()?;
    run_self_test(sync_opts.source.as_deref())?;

    let install_dir = backend.default_state_dir();
    let target_exe = install_dir.join("amnezia-route-sync.exe");
    let task_name = format!("Amnezia-Split-Route-Sync-{sid}");

    let mut normalized_opts = sync_opts.clone();
    if let Some(ref src) = normalized_opts.source {
        if src.contains(['"', '\r', '\n']) {
            return Err(AppError::Update(
                "Источник не должен содержать кавычки или переносы строк.".to_string(),
            ));
        }
        if !src.to_ascii_lowercase().starts_with("https://") {
            let abs = Path::new(src)
                .canonicalize()
                .map_err(|_| AppError::Update(format!("Не найден локальный источник: {src}")))?;
            normalized_opts.source = Some(clean_windows_path(abs).to_string_lossy().into_owned());
        }
    }

    let effective_state_dir = if let Some(ref sd) = normalized_opts.state_dir {
        let sd_raw = sd.to_string_lossy();
        if sd_raw.contains(['"', '\r', '\n']) {
            return Err(AppError::Update(
                "Путь --state-dir не должен содержать кавычки или переносы строк.".to_string(),
            ));
        }
        fs::create_dir_all(sd)?;
        let abs = clean_windows_path(sd.canonicalize().unwrap_or_else(|_| sd.clone()));
        normalized_opts.state_dir = Some(abs.clone());
        abs
    } else {
        install_dir.clone()
    };

    if normalized_opts.dry_run {
        let mut dry_only = normalized_opts.clone();
        dry_only.allow_vpn_reconnect = false;
        dry_only.keep_clients_open = false;
        return run_sync(&backend, &dry_only);
    }

    let existing_sync_xml = query_scheduled_task_xml(&task_name);
    let existing_fast_xml = query_scheduled_task_xml(startup::FAST_TASK_NAME);
    let fast_owned_by_user = existing_fast_xml.as_deref().is_some_and(|x| {
        let low = x.to_ascii_lowercase();
        (low.contains("start-amnezia-fast.ps1") || low.contains("amnezia-route-sync"))
            && (x.contains(&user_name) || x.contains(&sid))
    });
    let preserve_daily_schedule = daily_fast_schedule
        || fast_owned_by_user
        || existing_sync_xml
            .as_deref()
            .is_some_and(|x| x.contains("<ScheduleByDay>"));

    let _ = stop_scheduled_task(&task_name);

    crate::sync::import_repo_protected_ips_if_present(
        normalized_opts.source.as_deref(),
        &effective_state_dir,
    )?;

    // Докатываем прерванную транзакцию, если осталась
    if effective_state_dir
        .join(backend.journal_filename())
        .is_file()
    {
        let rec = SyncOptions {
            recover_only: true,
            allow_vpn_reconnect: normalized_opts.allow_vpn_reconnect,
            keep_clients_open: normalized_opts.keep_clients_open,
            state_dir: normalized_opts.state_dir.clone(),
            ..Default::default()
        };
        run_sync(&backend, &rec)?;
    }

    let temp_stage = tempfile::tempdir()?;
    let prepared_path = temp_stage.path().join("prepared-route-input.json");

    let mut dry_opts = normalized_opts.clone();
    dry_opts.dry_run = true;
    dry_opts.allow_vpn_reconnect = false;
    dry_opts.keep_clients_open = false;
    dry_opts.prepared_plan = Some(prepared_path.clone());
    run_sync(&backend, &dry_opts)?;

    fs::create_dir_all(&install_dir)?;
    if effective_state_dir != install_dir {
        let meta = serde_json::json!({
            "version": 1,
            "state_dir": effective_state_dir.to_string_lossy(),
        });
        atomic_write_private(&install_dir.join("install-meta.json"), &json_bytes(&meta)?)?;
    } else {
        let _ = crate::sync::remove_file_if_exists(&install_dir.join("install-meta.json"));
    }
    let current_exe = std::env::current_exe()?;
    replace_windows_executable(&current_exe, &target_exe)?;
    let _ = fs::remove_file(target_exe.with_extension("old.exe"));

    let mut initial_opts = normalized_opts.clone();
    initial_opts.prepared_plan = Some(prepared_path);
    run_sync(&backend, &initial_opts)?;

    let xml = build_sync_task_xml(
        &user_name,
        &target_exe,
        &install_dir,
        &normalized_opts,
        preserve_daily_schedule,
    );
    register_scheduled_task_xml(&task_name, &xml)?;

    // Если была установлена задача быстрого старта этого пользователя, бесшовно переводим её на Rust v3.
    if fast_owned_by_user {
        let fast_enabled = existing_fast_xml.as_deref().is_none_or(|x| {
            let low = x.to_ascii_lowercase();
            !low.contains("<enabled>false</enabled>") || low.contains("<enabled>true</enabled>")
        });
        startup::register_fast_startup_task_xml_with_opts(
            &user_name,
            &target_exe,
            &install_dir,
            normalized_opts.state_dir.as_deref(),
            fast_enabled,
        )?;
        let _ = fs::remove_file(install_dir.join("start-amnezia-fast.ps1"));
        println!(
            "Задача быстрого старта {} автоматически обновлена на нативный Rust v3.",
            startup::FAST_TASK_NAME
        );
    }
    // Очищаем устаревший скрипт v2 только после успешного применения и регистрации обеих задач
    let _ = fs::remove_file(install_dir.join("update-amnezia-routes.ps1"));

    println!("Установлено: {}", target_exe.display());
    if effective_state_dir.join("deferred-update.json").is_file() {
        println!(
            "Первичное применение отложено (причина указана выше). Проверенный список сохранён в deferred-update.json и применится при следующем запуске AmneziaVPN."
        );
    }
    if preserve_daily_schedule {
        println!("Обновление: ежедневно в 07:30 по местному времени.");
    } else {
        println!("Обновление: раз в неделю, в воскресенье в 12:00 по местному времени.");
    }
    if normalized_opts.youtube_ingest_direct {
        println!(
            "YouTube ingest direct включён. Перед эфиром: amnezia-route-sync probe youtube; OBS: YouTube - RTMPS, IPv4 Only."
        );
    }
    println!("Статус: amnezia-route-sync status");

    if let Err(err) = run_smb_disable(&install_dir) {
        eprintln!("ПРЕДУПРЕЖДЕНИЕ: SMB multichannel не изменён: {err}");
    }
    Ok(())
}

pub fn run_uninstall() -> Result<()> {
    let (_, sid) = current_user_name_and_sid()?;
    if sid == "S-1-5-18" {
        return Err(AppError::Update(
            "Uninstaller нельзя запускать от SYSTEM.".to_string(),
        ));
    }
    ensure_elevated(
        "Запустите удаление от имени администратора: задача автообновления зарегистрирована с наивысшими правами.",
    )?;

    let backend = WindowsBackend::new();
    let install_dir = backend.default_state_dir();
    let task_name = format!("Amnezia-Split-Route-Sync-{sid}");

    let _ = stop_scheduled_task(&task_name);
    let _ = delete_scheduled_task(&task_name);
    if scheduled_task_exists(&task_name) {
        return Err(AppError::Update(
            "Не удалось снять Scheduled Task; удаление остановлено.".to_string(),
        ));
    }

    if scheduled_task_exists(startup::FAST_TASK_NAME) {
        startup::cleanup_fast_startup_task_and_restore_autostart()?;
    }

    let custom_state_dir = fs::read_to_string(install_dir.join("install-meta.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(strip_utf8_bom(&s)).ok())
        .and_then(|v| {
            v.get("state_dir")
                .and_then(|d| d.as_str())
                .map(PathBuf::from)
        });
    let recover_dirs: Vec<PathBuf> = [Some(install_dir.clone()), custom_state_dir]
        .into_iter()
        .flatten()
        .collect();
    for dir_to_recover in &recover_dirs {
        let j_path = dir_to_recover.join(backend.journal_filename());
        if j_path.is_file() {
            let rec = SyncOptions {
                recover_only: true,
                state_dir: Some(dir_to_recover.clone()),
                ..Default::default()
            };
            run_sync(&backend, &rec)?;
        }
        if j_path.is_file() {
            return Err(AppError::Update(
                "Routing recovery не завершён; файлы сохранены.".to_string(),
            ));
        }
    }

    let lock = backend.acquire_lock(&install_dir)?;
    if lock.is_none() {
        return Err(AppError::Update(
            "Updater ещё работает; файлы сохранены. Повторите удаление после его завершения."
                .to_string(),
        ));
    }
    if recover_dirs
        .iter()
        .any(|d| d.join(backend.journal_filename()).is_file())
    {
        return Err(AppError::Update(
            "Updater оставил транзакцию; файлы сохранены. Повторите удаление для восстановления."
                .to_string(),
        ));
    }

    let smb_backup_path = install_dir.join(SMB_STATE_FILE);
    let mut preserve_smb_backup = false;
    if let Err(err) = run_smb_restore(&install_dir) {
        eprintln!("ПРЕДУПРЕЖДЕНИЕ: прежний SMB multichannel не восстановлен: {err}");
        if smb_backup_path.is_file() {
            eprintln!(
                "Резервная копия SMB сохранена: {} (для повторного восстановления: amnezia-route-sync smb restore).",
                smb_backup_path.display()
            );
            preserve_smb_backup = true;
        }
    }
    drop(lock);

    remove_install_dir_respecting_running_exe(
        &install_dir,
        preserve_smb_backup.then_some(smb_backup_path.as_path()),
    )?;

    println!(
        "Автоматизация удалена. Список RU Direct остался в AmneziaVPN — очистите его в интерфейсе приложения при необходимости."
    );
    Ok(())
}

pub(crate) fn replace_windows_executable(current_exe: &Path, target_exe: &Path) -> Result<()> {
    if current_exe.eq_ignore_ascii_case_path(target_exe) {
        return Ok(());
    }
    let bytes = fs::read(current_exe)?;
    let mut last_err = None;
    for attempt in 0..8u32 {
        match atomic_write_executable(target_exe, &bytes) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt == 3 && target_exe.exists() {
                    let old_exe = target_exe.with_extension("old.exe");
                    let _ = fs::remove_file(&old_exe);
                    if fs::rename(target_exe, &old_exe).is_ok() {
                        if atomic_write_executable(target_exe, &bytes).is_ok() {
                            let _ = fs::remove_file(&old_exe);
                            return Ok(());
                        }
                        let _ = fs::rename(&old_exe, target_exe);
                    }
                }
                thread::sleep(Duration::from_millis(150));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        AppError::Update(format!("Не удалось обновить {}", target_exe.display()))
    }))
}

pub(crate) fn remove_install_dir_respecting_running_exe(
    install_dir: &Path,
    preserve_file: Option<&Path>,
) -> Result<()> {
    if !install_dir.exists() {
        return Ok(());
    }
    let current_exe = std::env::current_exe().ok();
    let target_exe = install_dir.join("amnezia-route-sync.exe");
    let running_from_install = current_exe
        .as_ref()
        .is_some_and(|cur| cur.eq_ignore_ascii_case_path(&target_exe));

    if !running_from_install && preserve_file.is_none() {
        fs::remove_dir_all(install_dir)?;
        return Ok(());
    }

    for entry in fs::read_dir(install_dir)? {
        let entry = entry?;
        let p = entry.path();
        if running_from_install && p.eq_ignore_ascii_case_path(&target_exe) {
            continue;
        }
        if preserve_file.is_some_and(|keep| p.eq_ignore_ascii_case_path(keep)) {
            continue;
        }
        if p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
    }

    if running_from_install {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let cmd_exe = Path::new(&sys_root).join("System32").join("cmd.exe");
        let cleanup_arg = if preserve_file.is_some() {
            format!(
                "/c ping 127.0.0.1 -n 2 >nul & del /f /q \"{}\"",
                target_exe.display()
            )
        } else {
            format!(
                "/c ping 127.0.0.1 -n 2 >nul & del /f /q \"{}\" & rmdir /q \"{}\"",
                target_exe.display(),
                install_dir.display()
            )
        };
        let _ = Command::new(cmd_exe)
            .raw_arg(cleanup_arg)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    Ok(())
}

pub(crate) trait PathEqIgnoreCase {
    fn eq_ignore_ascii_case_path(&self, other: &Path) -> bool;
}

fn normalized_win_path_key(path: &Path) -> String {
    let resolved = path
        .canonicalize()
        .map(clean_windows_path)
        .unwrap_or_else(|_| clean_windows_path(path.to_path_buf()));
    resolved
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

impl PathEqIgnoreCase for Path {
    fn eq_ignore_ascii_case_path(&self, other: &Path) -> bool {
        normalized_win_path_key(self) == normalized_win_path_key(other)
    }
}

fn describe_scheduled_task(task_name: &str) -> &'static str {
    let Some(xml) = query_scheduled_task_xml(task_name) else {
        return if scheduled_task_exists(task_name) {
            "установлена (нет доступа к XML без прав администратора)"
        } else {
            "отсутствует"
        };
    };
    let low = xml.to_ascii_lowercase();
    if low.contains("<enabled>false</enabled>") && !low.contains("<enabled>true</enabled>") {
        return "отключена";
    }
    if low.contains("update-amnezia-routes.ps1") || low.contains("start-amnezia-fast.ps1") {
        return "УСТАРЕЛА (PowerShell v2 — обновите через amnezia-route-sync install от имени администратора)";
    }
    if low.contains("amnezia-route-sync.exe") {
        return "установлена (нативный Rust v3)";
    }
    "установлена (нестандартное действие)"
}

pub(crate) fn inspect_conf_flags(conf_subkey: &str) -> (bool, bool, bool, bool) {
    let sub_w = to_wide(conf_subkey);
    let mut hkey: HKEY = ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) }
        != ERROR_SUCCESS
    {
        return (false, false, false, false);
    }
    let read_bool = |name: &str| -> bool {
        match reg_read_raw_value(hkey, name) {
            Some((REG_SZ | REG_EXPAND_SZ, raw)) => {
                let s = decode_reg_sz_bytes(&raw);
                matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1")
            }
            Some((REG_DWORD, raw)) if raw.len() == 4 => {
                u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0
            }
            _ => false,
        }
    };
    let apps_split = read_bool("appsSplitTunnelingEnabled");
    let kill_switch = read_bool("killSwitchEnabled");
    let save_logs = read_bool("saveLogs");
    let has_app_entries = ["ExceptApps", "ForwardApps"].into_iter().any(|k| {
        reg_read_raw_value(hkey, k).is_some_and(|(_, raw)| {
            // Пустой JSON-массив `[]` в QVariant весит ~36 байт; непустой список EXE > 64 байт.
            raw.len() > 64
        })
    });
    unsafe { RegCloseKey(hkey) };
    (apps_split, has_app_entries, kill_switch, save_logs)
}

pub fn run_status(state_dir_override: Option<&Path>) -> Result<()> {
    let backend = WindowsBackend::new();
    backend.warn_broken_ipv6();
    let state_dir = state_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| backend.default_state_dir());
    let routing = backend.read_routing_state()?;
    let managed_path = state_dir.join(backend.managed_filename());
    let managed = crate::sync::load_string_list(&managed_path).unwrap_or_default();
    let managed_count = managed.len();
    let manual_count = crate::sync::count_manual_entries(&routing.sites, &managed);
    let session = backend.inspect_session(-1)?;
    let (apps_split, has_app_entries, kill_switch, save_logs) =
        inspect_conf_flags(&backend.conf_subkey());

    println!("Ветка реестра: HKCU\\{}", backend.conf_subkey());
    println!("Записей в Conf\\ExceptSites: {}", routing.sites.len());
    println!("routeMode: {:?} (нужно Some(2))", routing.mode);
    println!(
        "sitesSplitTunnelingEnabled: {:?} (нужно Some(true))",
        routing.enabled
    );
    println!(
        "killSwitchEnabled: {kill_switch}; appsSplitTunnelingEnabled: {apps_split} (программ в списке: {}); saveLogs: {save_logs}",
        if has_app_entries {
            "есть"
        } else {
            "нет"
        }
    );
    println!("Записей под управлением amnezia-route-sync: {managed_count}");
    println!("Ручных записей пользователя (сохраняются всегда, включая --lite): {manual_count}");
    println!(
        "GUI запущена: {}; VPN-туннель активен: {}",
        session.gui_running, session.connected
    );
    if let Ok((_, sid)) = current_user_name_and_sid() {
        let task_name = format!("Amnezia-Split-Route-Sync-{sid}");
        println!(
            "Задача Планировщика ({task_name}): {}",
            describe_scheduled_task(&task_name)
        );
    }
    println!(
        "Задача быстрого старта ({}): {}",
        startup::FAST_TASK_NAME,
        describe_scheduled_task(startup::FAST_TASK_NAME)
    );
    if apps_split {
        println!(
            "ПОДСКАЗКА (скорость подключения): включено раздельное туннелирование приложений (mullvad-split-tunnel.sys, Amnezia Issue #1996) — это замедляет подъём туннеля и может вызывать зависание «Подключение...»."
        );
    }
    if routing.sites.len() > 1100 {
        let wfp_count = if kill_switch {
            routing.sites.len() * 2
        } else {
            0
        };
        println!(
            "ПОДСКАЗКА (скорость подключения): при каждом старте служба Amnezia синхронно ставит {} маршрутов и {} WFP-фильтров. Для ускорения подключения используйте профиль --lite (~1010 маршрутов).",
            routing.sites.len(),
            wfp_count
        );
    }

    let deferred_file = state_dir.join("deferred-update.json");
    if deferred_file.is_file() {
        println!("Есть отложенное обновление: {}", deferred_file.display());
    }
    let status_file = state_dir.join("status.json");
    if status_file.is_file() {
        println!("--- status.json ---");
        println!("{}", fs::read_to_string(&status_file)?.trim());
    } else {
        println!("status.json отсутствует: {}", status_file.display());
    }
    Ok(())
}
