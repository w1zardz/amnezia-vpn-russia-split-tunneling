use std::fs;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIpForwardTable2, GetIpInterfaceEntry,
    IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP, IF_TYPE_PROP_VIRTUAL,
    IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_TABLE2,
    MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ,
    REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{
    ABOVE_NORMAL_PRIORITY_CLASS, GetCurrentProcess, GetPriorityClass, SetPriorityClass,
};

use super::{TunnelReadiness, tunnel_readiness};
use crate::error::{AppError, Result};
use crate::platform::common::wired_beats_optional_competitors;
use crate::platform::windows::{
    WindowsBackend, current_user_name_and_sid, decode_reg_sz_bytes, delete_scheduled_task,
    ensure_elevated, find_amnezia_exe, is_amnezia_gui_running_in_current_session,
    is_service_running, reg_read_raw_value, register_scheduled_task_xml, run_install,
    scheduled_task_exists, stop_scheduled_task, to_wide,
};
use crate::sync::{PlatformBackend, SyncOptions, remove_file_if_exists, run_sync};
use crate::util::{atomic_write_private, json_bytes, strip_utf8_bom};

pub(crate) const FAST_TASK_NAME: &str = "AmneziaVPN-FastAutostart";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DISABLE_APP_SPLIT_PENDING: &str = "disable-app-split.pending";

// Compete with other logon tasks only until the GUI launches. Do not change
// the priority of the VPN, any other process or the user's task scheduler.
struct LaunchPriority(u32);

impl LaunchPriority {
    fn raise() -> Self {
        let process = unsafe { GetCurrentProcess() };
        let previous = unsafe { GetPriorityClass(process) };
        if previous != 0 && unsafe { SetPriorityClass(process, ABOVE_NORMAL_PRIORITY_CLASS) } != 0 {
            Self(previous)
        } else {
            Self(0)
        }
    }
}

impl Drop for LaunchPriority {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { SetPriorityClass(GetCurrentProcess(), self.0) };
        }
    }
}

// Only the local installation may opt in, never a custom route source or --state-dir.
pub fn request_disable_app_split() -> Result<()> {
    let backend = WindowsBackend::new();
    let pending = backend.default_state_dir().join(DISABLE_APP_SPLIT_PENDING);
    atomic_write_private(&pending, b"1\n")?;
    if apply_pending_app_split(&backend, &pending)? {
        println!("Исключения программ выключены. Список сохранён.");
    } else {
        println!(
            "Amnezia активна. Исключения программ отключатся при следующем startup run до открытия AmneziaVPN."
        );
    }
    Ok(())
}

fn apply_pending_app_split(backend: &WindowsBackend, pending: &Path) -> Result<bool> {
    if !pending.is_file() {
        return Ok(false);
    }
    if fs::read(pending)? != b"1\n" {
        return Err(AppError::Update(
            "Недопустимый запрос отключения исключений программ.".into(),
        ));
    }
    let session = backend.inspect_session(-1)?;
    if session.gui_running || session.connected {
        return Ok(false);
    }
    let conf = to_wide(&backend.conf_subkey());
    let mut key: HKEY = ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            conf.as_ptr(),
            0,
            KEY_READ | KEY_SET_VALUE,
            &mut key,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(AppError::Update(format!(
            "Не удалось открыть настройки AmneziaVPN ({rc})."
        )));
    }
    let name = "appsSplitTunnelingEnabled";
    let value = to_wide("false");
    let rc = unsafe {
        RegSetValueExW(
            key,
            to_wide(name).as_ptr(),
            0,
            REG_SZ,
            value.as_ptr().cast(),
            (value.len() * 2) as u32,
        )
    };
    let verified = rc == ERROR_SUCCESS
        && reg_read_raw_value(key, name)
            .is_some_and(|(kind, bytes)| kind == REG_SZ && decode_reg_sz_bytes(&bytes) == "false");
    unsafe { RegCloseKey(key) };
    if !verified {
        return Err(AppError::Update(format!(
            "Не удалось подтвердить отключение исключений программ ({rc})."
        )));
    }
    remove_file_if_exists(pending)?;
    Ok(true)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BootNetworkState {
    pub any_physical_ready: bool,
    pub wired_adapter_present: bool,
    pub wired_ready: bool,
    pub wifi_ready: bool,
    pub mobile_conflict: bool,
    pub wifi_conflict: bool,
    pub priority_conflict: bool,
    pub wired_indices: Vec<u32>,
    pub wifi_indices: Vec<u32>,
    pub mobile_indices: Vec<u32>,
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

fn is_virtual_or_tunnel_adapter(if_type: u32, desc: &str) -> bool {
    if matches!(
        if_type,
        IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PPP | IF_TYPE_PROP_VIRTUAL
    ) {
        return true;
    }
    let low = desc.to_ascii_lowercase();
    [
        "wireguard",
        "amnezia",
        "wintun",
        "hyper-v",
        "vethernet",
        "virtual",
        "vmware",
        "virtualbox",
        "bluetooth",
        "wan miniport",
        "tap-windows",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn is_mobile_adapter(desc: &str, gateway: &str) -> bool {
    if gateway == "172.20.10.1" {
        return true;
    }
    let low = desc.to_ascii_lowercase();
    [
        "apple mobile device",
        "iphone",
        "ipad",
        "remote ndis",
        "rndis",
        "usb ncm",
        "cdc ncm",
        "cdc ecm",
        "tether",
        "mobile ethernet",
        "wwan",
        "mobile broadband",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn is_wireless_adapter(if_type: u32, desc: &str) -> bool {
    if if_type == IF_TYPE_IEEE80211 {
        return true;
    }
    let low = desc.to_ascii_lowercase();
    low.contains("wi-fi")
        || low.contains("wifi")
        || low.contains("wireless")
        || low.contains("802.11")
}

pub fn inspect_boot_network_state() -> Result<BootNetworkState> {
    let mut buf_len: u32 = 32_768;
    let mut buffer_u64 = vec![0u64; (buf_len as usize).div_ceil(8)];
    let flags = GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut last_rc = ERROR_BUFFER_OVERFLOW;
    for attempt in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                ptr::null(),
                buffer_u64.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_len,
            )
        };
        last_rc = rc;
        if rc != ERROR_BUFFER_OVERFLOW || attempt == 2 {
            break;
        }
        buffer_u64.resize((buf_len as usize).div_ceil(8), 0);
    }
    if last_rc == ERROR_NO_DATA {
        return Ok(BootNetworkState::default());
    }
    if last_rc != NO_ERROR {
        return Err(AppError::Update(format!(
            "GetAdaptersAddresses завершился с кодом {last_rc}"
        )));
    }

    let mut wired_adapter_present = false;
    let mut wired_ready = false;
    let mut wifi_ready = false;
    let mut any_physical_ready = false;
    let mut wired_indices = Vec::new();
    let mut wifi_indices = Vec::new();
    let mut mobile_indices = Vec::new();

    let mut cur = buffer_u64.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        let adapter = unsafe { &*cur };
        let friendly = unsafe { wide_ptr_to_string(adapter.FriendlyName) };
        let description = unsafe { wide_ptr_to_string(adapter.Description) };
        let combined = format!("{friendly} {description}");

        if !is_virtual_or_tunnel_adapter(adapter.IfType, &combined) {
            let mobile_by_desc = is_mobile_adapter(&combined, "");
            let wireless = is_wireless_adapter(adapter.IfType, &combined);
            if !mobile_by_desc && !wireless && adapter.IfType == IF_TYPE_ETHERNET_CSMACD {
                wired_adapter_present = true;
            }

            if adapter.OperStatus == IfOperStatusUp {
                let mut gateway_ip: Option<Ipv4Addr> = None;
                let mut gw = adapter.FirstGatewayAddress;
                while !gw.is_null() {
                    let gw_ref = unsafe { &*gw };
                    if !gw_ref.Address.lpSockaddr.is_null() {
                        let sa = unsafe { &*gw_ref.Address.lpSockaddr };
                        if sa.sa_family == AF_INET {
                            let sin =
                                unsafe { &*(gw_ref.Address.lpSockaddr.cast::<SOCKADDR_IN>()) };
                            let ip =
                                Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                            if !ip.is_unspecified() {
                                gateway_ip = Some(ip);
                                break;
                            }
                        }
                    }
                    gw = gw_ref.Next;
                }

                let mut has_valid_unicast = false;
                let mut uni = adapter.FirstUnicastAddress;
                while !uni.is_null() {
                    let uni_ref = unsafe { &*uni };
                    if !uni_ref.Address.lpSockaddr.is_null() {
                        let sa = unsafe { &*uni_ref.Address.lpSockaddr };
                        if sa.sa_family == AF_INET {
                            let sin =
                                unsafe { &*(uni_ref.Address.lpSockaddr.cast::<SOCKADDR_IN>()) };
                            let ip =
                                Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                            let oct = ip.octets();
                            if oct[0] != 127 && oct[0] != 0 && !(oct[0] == 169 && oct[1] == 254) {
                                has_valid_unicast = true;
                                break;
                            }
                        }
                    }
                    uni = uni_ref.Next;
                }

                if let (Some(gw_v4), true) = (gateway_ip, has_valid_unicast) {
                    any_physical_ready = true;
                    let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
                    let gw_str = gw_v4.to_string();
                    if is_mobile_adapter(&combined, &gw_str) {
                        if if_index > 0 && !mobile_indices.contains(&if_index) {
                            mobile_indices.push(if_index);
                        }
                    } else if wireless {
                        wifi_ready = true;
                        if if_index > 0 && !wifi_indices.contains(&if_index) {
                            wifi_indices.push(if_index);
                        }
                    } else {
                        wired_ready = true;
                        wired_adapter_present = true;
                        if if_index > 0 && !wired_indices.contains(&if_index) {
                            wired_indices.push(if_index);
                        }
                    }
                }
            }
        }
        cur = adapter.Next;
    }

    let mobile_conflict = wired_ready && !mobile_indices.is_empty();
    let wifi_conflict = wired_ready && !wifi_indices.is_empty();
    let priority_conflict = mobile_conflict || wifi_conflict;

    Ok(BootNetworkState {
        any_physical_ready,
        wired_adapter_present,
        wired_ready,
        wifi_ready,
        mobile_conflict,
        wifi_conflict,
        priority_conflict,
        wired_indices,
        wifi_indices,
        mobile_indices,
    })
}

pub fn ipv4_default_total_metric(interface_index: u32) -> Option<u32> {
    if interface_index == 0 {
        return None;
    }
    let mut ip_row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    ip_row.Family = AF_INET;
    ip_row.InterfaceIndex = interface_index;
    if unsafe { GetIpInterfaceEntry(&mut ip_row) } != NO_ERROR {
        return None;
    }

    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) } != NO_ERROR || table_ptr.is_null() {
        return None;
    }
    let mut min_route_metric: Option<u32> = None;
    unsafe {
        let table = &*table_ptr;
        let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
        for r in rows {
            if r.InterfaceIndex == interface_index
                && r.DestinationPrefix.PrefixLength == 0
                && r.DestinationPrefix.Prefix.si_family == AF_INET
            {
                min_route_metric = Some(match min_route_metric {
                    Some(cur) => cur.min(r.Metric),
                    None => r.Metric,
                });
            }
        }
        FreeMibTable(table_ptr.cast());
    }

    min_route_metric.map(|rm| ip_row.Metric.saturating_add(rm))
}

pub fn run_fast_startup(
    amnezia_exe_override: Option<&Path>,
    state_dir_override: Option<&Path>,
    max_wait_seconds: u64,
    wired_grace_seconds: u64,
    dry_run: bool,
) -> Result<()> {
    let started_at = Instant::now();
    if max_wait_seconds > 600 {
        return Err(AppError::Update(
            "--max-wait-seconds не должен превышать 600 с.".to_string(),
        ));
    }
    let priority = (!dry_run).then(LaunchPriority::raise);
    let backend = WindowsBackend::new();
    let install_dir = backend.default_state_dir();
    let pending = install_dir.join(DISABLE_APP_SPLIT_PENDING);
    let state_dir = state_dir_override.unwrap_or(&install_dir);
    let deferred_path = state_dir.join("deferred-update.json");
    let journal_path = state_dir.join(backend.journal_filename());
    let gui_running = is_amnezia_gui_running_in_current_session();
    if gui_running && !dry_run {
        return Ok(());
    }

    let exe_path = match amnezia_exe_override {
        Some(p) => p.to_path_buf(),
        None => find_amnezia_exe()?,
    };
    if !exe_path.is_file() {
        return Err(AppError::Update(format!(
            "AmneziaVPN executable not found: {}",
            exe_path.display()
        )));
    }

    // Only local work here. Use the time Windows spends bringing up DHCP.
    if !dry_run {
        if let Err(err) = apply_pending_app_split(&backend, &pending) {
            eprintln!("Не удалось отключить исключения программ: {err}");
        }
        if deferred_path.is_file() || journal_path.is_file() {
            let apply_opts = SyncOptions {
                apply_deferred: true,
                state_dir: Some(state_dir.to_path_buf()),
                ..Default::default()
            };
            if let Err(err) = run_sync(&backend, &apply_opts) {
                eprintln!(
                    "Не удалось применить отложенный список или восстановить транзакцию: {err}"
                );
            }
        }
    }

    let deadline = started_at + Duration::from_secs(max_wait_seconds);
    let wired_grace = started_at + Duration::from_secs(wired_grace_seconds.min(max_wait_seconds));
    let mut net_state;
    loop {
        let daemon_ok = is_service_running(super::DAEMON_SERVICE_NAME);
        net_state = match inspect_boot_network_state() {
            Ok(state) => state,
            Err(err) if dry_run => return Err(err),
            // A transient IP Helper error must not suppress the only logon launch.
            Err(_) => BootNetworkState::default(),
        };
        if gui_running || Instant::now() >= deadline {
            break;
        }
        if daemon_ok
            && net_state.any_physical_ready
            && (net_state.wired_ready
                || !net_state.wired_adapter_present
                || Instant::now() >= wired_grace)
        {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    if net_state.priority_conflict && !net_state.wired_indices.is_empty() {
        let mut competitors = net_state.wifi_indices.clone();
        competitors.extend_from_slice(&net_state.mobile_indices);
        let conflict_deadline = Instant::now() + Duration::from_millis(2500);
        while Instant::now() < conflict_deadline {
            let wired_metrics: Vec<u32> = net_state
                .wired_indices
                .iter()
                .filter_map(|&idx| ipv4_default_total_metric(idx))
                .collect();
            let comp_metrics: Vec<Option<u32>> = competitors
                .iter()
                .map(|&idx| ipv4_default_total_metric(idx))
                .collect();
            if wired_beats_optional_competitors(&wired_metrics, &comp_metrics) {
                break;
            }
            thread::sleep(Duration::from_millis(150));
        }
    }

    let auto_connect = backend.auto_connect_enabled();
    let apps_split_enabled = super::inspect_conf_flags(&backend.conf_subkey()).0;
    let gui_running = is_amnezia_gui_running_in_current_session();
    if dry_run {
        let report = serde_json::json!({
            "daemon_running": is_service_running(super::DAEMON_SERVICE_NAME),
            "gui_running": gui_running,
            "auto_connect": auto_connect,
            "tunnel": tunnel_readiness(),
            "network": net_state,
            "deferred_pending": deferred_path.is_file(),
            "apps_split_enabled": apps_split_enabled,
            "disable_app_split_pending": pending.is_file(),
            "amnezia_exe": exe_path,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    // A manual launch while waiting for DHCP must win.
    if gui_running {
        return Ok(());
    }
    let mut cmd = Command::new(&exe_path);
    cmd.arg("--autostart");
    if let Some(parent) = exe_path.parent() {
        cmd.current_dir(parent);
    }
    cmd.creation_flags(CREATE_NO_WINDOW);
    let launch_ms = started_at.elapsed().as_millis();
    let mut attempts = 0u8;
    let mut tunnel = TunnelReadiness::Waiting;
    drop(priority);
    let result = launch_and_check(&mut cmd, auto_connect, &mut attempts, &mut tunnel);
    // Keep only the last launch. No command lines, server addresses or raw daemon messages.
    let report = serde_json::json!({
        "at": chrono::Utc::now().to_rfc3339(),
        "launch_ms": launch_ms,
        "elapsed_ms": started_at.elapsed().as_millis(),
        "attempts": attempts,
        "auto_connect": auto_connect,
        "apps_split_enabled": apps_split_enabled,
        "disable_app_split_pending": pending.is_file(),
        "tunnel": tunnel,
        "ok": result.is_ok(),
    });
    if let Err(err) = atomic_write_private(
        &install_dir.join("startup-status.json"),
        &json_bytes(&report)?,
    ) {
        eprintln!("Не удалось сохранить результат автозапуска: {err}");
    }
    result
}

fn launch_and_check(
    cmd: &mut Command,
    auto_connect: bool,
    attempts: &mut u8,
    tunnel: &mut TunnelReadiness,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        *attempts += 1;
        let mut child = cmd
            .spawn()
            .map_err(|e| AppError::Update(format!("Не удалось запустить AmneziaVPN.exe: {e}")))?;
        if !auto_connect {
            return Ok(());
        }
        let launched = Instant::now();
        loop {
            if let Some(exit) = child.try_wait()? {
                if is_amnezia_gui_running_in_current_session() {
                    // Single-instance handoff to an existing GUI.
                } else if !exit.success()
                    && *attempts == 1
                    && launched.elapsed() < Duration::from_secs(10)
                    && !super::is_tunnel_running()
                {
                    thread::sleep(Duration::from_secs(1));
                    if !is_amnezia_gui_running_in_current_session() && !super::is_tunnel_running() {
                        break;
                    }
                } else {
                    return Err(AppError::Update(format!(
                        "AmneziaVPN завершилась до подключения ({exit})."
                    )));
                }
            }
            *tunnel = tunnel_readiness();
            if matches!(
                tunnel,
                TunnelReadiness::WireGuardTraffic | TunnelReadiness::OtherTunnel
            ) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(AppError::Update(
                    "За 60 с автоподключение не подтверждено. AmneziaVPN оставлена открытой."
                        .into(),
                ));
            }
            thread::sleep(Duration::from_millis(500));
        }
    }
}

#[allow(dead_code)]
pub(crate) fn register_fast_startup_task_xml(
    user_name: &str,
    installed_exe: &Path,
    install_dir: &Path,
) -> Result<()> {
    register_fast_startup_task_xml_with_opts(user_name, installed_exe, install_dir, None, true)
}

pub(crate) fn register_fast_startup_task_xml_with_opts(
    user_name: &str,
    installed_exe: &Path,
    install_dir: &Path,
    custom_state_dir: Option<&Path>,
    enabled: bool,
) -> Result<()> {
    let user_escaped = super::xml_escape(user_name);
    let exe_escaped = super::xml_escape(&installed_exe.to_string_lossy());
    let dir_escaped = super::xml_escape(&install_dir.to_string_lossy());
    let enabled_str = if enabled { "true" } else { "false" };
    let args_str = match custom_state_dir {
        Some(sd) => format!("startup run --state-dir \"{}\"", sd.display()),
        None => "startup run".to_string(),
    };
    let args_escaped = super::xml_escape(&args_str);
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
         <Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
           <Triggers>\n\
             <LogonTrigger>\n\
               <Enabled>{enabled_str}</Enabled>\n\
               <UserId>{user_escaped}</UserId>\n\
             </LogonTrigger>\n\
           </Triggers>\n\
           <Principals>\n\
             <Principal id=\"Author\">\n\
               <UserId>{user_escaped}</UserId>\n\
               <LogonType>InteractiveToken</LogonType>\n\
               <RunLevel>LeastPrivilege</RunLevel>\n\
             </Principal>\n\
           </Principals>\n\
           <Settings>\n\
             <Enabled>{enabled_str}</Enabled>\n\
             <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n\
             <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
             <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
             <StartWhenAvailable>true</StartWhenAvailable>\n\
             <Priority>4</Priority>\n\
             <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>\n\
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
    register_scheduled_task_xml(FAST_TASK_NAME, &xml)
}

pub fn run_fast_startup_install(
    apply_routes_now: bool,
    keep_clients_open: bool,
    disable_app_split: bool,
) -> Result<()> {
    ensure_elevated(
        "Для настройки системных параметров быстрого старта нужны права администратора.",
    )?;

    println!("[1/5] Отключение HiberbootEnabled и расширение пула эфемерных UDP-портов...");
    let power_subkey = to_wide("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power");
    let mut hkey: HKEY = ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            power_subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    } == ERROR_SUCCESS
    {
        let name_w = to_wide("HiberbootEnabled");
        let zero: u32 = 0;
        let _ = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_DWORD,
                (&zero as *const u32).cast::<u8>(),
                4,
            )
        };
        unsafe { RegCloseKey(hkey) };
    }
    let _ = Command::new("netsh.exe")
        .args([
            "int",
            "ipv4",
            "set",
            "dynamicport",
            "udp",
            "start=16384",
            "num=49152",
        ])
        .output();
    let _ = Command::new("netsh.exe")
        .args([
            "int",
            "ipv6",
            "set",
            "dynamicport",
            "udp",
            "start=16384",
            "num=49152",
        ])
        .output();

    println!("[2/5] Перевод драйвера AmneziaVPNSplitTunnel в demand (обход Issue #1996)...");
    let _ = Command::new("sc.exe")
        .args(["config", "AmneziaVPNSplitTunnel", "start=", "demand"])
        .output();

    let conf_subkey_str = "Software\\AmneziaVPN.ORG\\AmneziaVPN\\Conf";
    let (apps_split_active, has_app_entries, _, _) = super::inspect_conf_flags(conf_subkey_str);
    if disable_app_split {
        request_disable_app_split()?;
    }
    if !disable_app_split && apps_split_active {
        println!(
            "ВНИМАНИЕ: appsSplitTunnelingEnabled сохранён включённым (исключения приложений: {}). При зависаниях драйвера mullvad-split-tunnel.sys (Issue #1996) добавьте --disable-app-split.",
            if has_app_entries {
                "есть"
            } else {
                "пусто"
            }
        );
    }

    println!("[3/5] Установка AmneziaRouteSync и обновление расписания на ежедневное 07:30...");
    let install_opts = if apply_routes_now {
        SyncOptions {
            allow_vpn_reconnect: true,
            keep_clients_open,
            ..Default::default()
        }
    } else {
        SyncOptions::default()
    };
    run_install(&install_opts, true)?;

    println!(
        "[4/5] Настройка мгновенного автозапуска \\{FAST_TASK_NAME} (0 сек задержки, Priority 4)..."
    );
    let backend = WindowsBackend::new();
    let install_dir = crate::sync::PlatformBackend::default_state_dir(&backend);
    let installed_exe = install_dir.join("amnezia-route-sync.exe");
    let autostart_backup_path = install_dir.join("autostart-backup.json");

    let run_subkey = to_wide("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
    let mut prev_run_cmd: Option<String> = None;
    let mut run_read_hk: HKEY = ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            run_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut run_read_hk,
        )
    } == ERROR_SUCCESS
    {
        if let Some((vt, raw)) = reg_read_raw_value(run_read_hk, "AmneziaVPN") {
            if matches!(vt, REG_SZ | REG_EXPAND_SZ) {
                let s = decode_reg_sz_bytes(&raw);
                if !s.trim().is_empty() {
                    prev_run_cmd = Some(s);
                }
            }
        }
        unsafe { RegCloseKey(run_read_hk) };
    }
    if !autostart_backup_path.is_file() {
        let doc = serde_json::json!({
            "version": 1,
            "run_value": prev_run_cmd,
        });
        let _ = atomic_write_private(&autostart_backup_path, &json_bytes(&doc)?);
    }

    let (user_name, _) = current_user_name_and_sid()?;
    register_fast_startup_task_xml(&user_name, &installed_exe, &install_dir)?;

    let mut run_hkey: HKEY = ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            run_subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut run_hkey,
        )
    } == ERROR_SUCCESS
    {
        let amn_w = to_wide("AmneziaVPN");
        let _ = unsafe { RegDeleteValueW(run_hkey, amn_w.as_ptr()) };
        unsafe { RegCloseKey(run_hkey) };
    }
    let _ = delete_scheduled_task("AmneziaVPN-DelayedAutostart");
    let _ = fs::remove_file(install_dir.join("start-amnezia-fast.ps1"));

    println!("[5/5] Готово: быстрый старт сети и AmneziaVPN настроен.");
    Ok(())
}

pub(crate) fn cleanup_fast_startup_task_and_restore_autostart() -> Result<()> {
    let _ = stop_scheduled_task(FAST_TASK_NAME);
    let _ = delete_scheduled_task(FAST_TASK_NAME);
    if scheduled_task_exists(FAST_TASK_NAME) {
        return Err(AppError::Update(format!(
            "Не удалось удалить Scheduled Task {FAST_TASK_NAME}."
        )));
    }

    let backend = WindowsBackend::new();
    let install_dir = crate::sync::PlatformBackend::default_state_dir(&backend);
    let autostart_backup_path = install_dir.join("autostart-backup.json");
    remove_file_if_exists(&install_dir.join(DISABLE_APP_SPLIT_PENDING))?;
    let saved_run_cmd: Option<Option<String>> = fs::read_to_string(&autostart_backup_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(strip_utf8_bom(&s)).ok())
        .map(|doc| {
            doc.get("run_value")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });

    let restore_cmd: Option<String> = match saved_run_cmd {
        Some(explicit) => explicit,
        None => {
            // Совместимость с задачами v2 без autostart-backup.json: проверяем Conf\autoStart.
            let conf_w = to_wide("Software\\AmneziaVPN.ORG\\AmneziaVPN\\Conf");
            let mut conf_hk: HKEY = ptr::null_mut();
            let mut should_restore = false;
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
                let parse_bool = |name: &str| -> Option<bool> {
                    let (vt, raw) = reg_read_raw_value(conf_hk, name)?;
                    match vt {
                        REG_SZ | REG_EXPAND_SZ => {
                            let s = decode_reg_sz_bytes(&raw);
                            let t = s.trim();
                            if t.eq_ignore_ascii_case("true") || t == "1" {
                                Some(true)
                            } else if t.eq_ignore_ascii_case("false") || t == "0" {
                                Some(false)
                            } else {
                                None
                            }
                        }
                        REG_DWORD if raw.len() == 4 => {
                            Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0)
                        }
                        _ => None,
                    }
                };
                should_restore = match parse_bool("autoStart") {
                    Some(v) => v,
                    None => parse_bool("autoConnect").unwrap_or(false),
                };
                unsafe { RegCloseKey(conf_hk) };
            }
            if should_restore {
                find_amnezia_exe()
                    .ok()
                    .map(|exe| format!("\"{}\" --autostart", exe.display()))
            } else {
                None
            }
        }
    };

    if let Some(cmd_str) = restore_cmd {
        let run_subkey = to_wide("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
        let mut run_hk: HKEY = ptr::null_mut();
        if unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                run_subkey.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_READ | KEY_SET_VALUE,
                ptr::null(),
                &mut run_hk,
                ptr::null_mut(),
            )
        } == ERROR_SUCCESS
        {
            if reg_read_raw_value(run_hk, "AmneziaVPN").is_none() {
                let amn_w = to_wide("AmneziaVPN");
                let cmd_w = to_wide(&cmd_str);
                let _ = unsafe {
                    RegSetValueExW(
                        run_hk,
                        amn_w.as_ptr(),
                        0,
                        REG_SZ,
                        cmd_w.as_ptr().cast::<u8>(),
                        (cmd_w.len() * 2) as u32,
                    )
                };
            }
            unsafe { RegCloseKey(run_hk) };
        }
    }
    let _ = crate::sync::remove_file_if_exists(&autostart_backup_path);

    Ok(())
}

pub fn run_fast_startup_uninstall() -> Result<()> {
    ensure_elevated("Для удаления задачи автозапуска нужны права администратора.")?;
    cleanup_fast_startup_task_and_restore_autostart()?;
    println!("Задача {FAST_TASK_NAME} удалена.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{TUNNEL_SERVICE_NAME, wireguard_readiness};
    use super::*;
    use windows_sys::Win32::System::Registry::RegDeleteTreeW;

    #[test]
    fn wireguard_needs_a_connected_status_with_a_handshake_before_counting_traffic() {
        assert_eq!(TUNNEL_SERVICE_NAME, "AmneziaWGTunnel$AmneziaVPN");
        let mut status =
            serde_json::json!({"type":"status", "connected":false, "date":"now", "rxBytes":42});
        assert_eq!(wireguard_readiness(&status), TunnelReadiness::Waiting);
        status["connected"] = true.into();
        status["date"] = " ".into();
        assert_eq!(wireguard_readiness(&status), TunnelReadiness::Waiting);
        status["date"] = "now".into();
        status["rxBytes"] = 0.into();
        assert_eq!(
            wireguard_readiness(&status),
            TunnelReadiness::WireGuardHandshake
        );
        status["rxBytes"] = 1.into();
        assert_eq!(
            wireguard_readiness(&status),
            TunnelReadiness::WireGuardTraffic
        );
        status["type"] = "disconnected".into();
        assert_eq!(wireguard_readiness(&status), TunnelReadiness::Waiting);
    }

    #[test]
    fn app_split_change_is_explicit_deferred_and_one_shot() {
        struct TestKey(String, HKEY);
        impl Drop for TestKey {
            fn drop(&mut self) {
                unsafe {
                    RegCloseKey(self.1);
                    RegDeleteTreeW(HKEY_CURRENT_USER, to_wide(&self.0).as_ptr());
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let pending = dir.path().join(DISABLE_APP_SPLIT_PENDING);
        let root = format!(
            r"Software\AmneziaRouteSyncTest-Startup-{}",
            std::process::id()
        );
        let mut backend = WindowsBackend::with_test_root(&root, "5.1.1.10");
        let mut key = ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                to_wide(&backend.conf_subkey()).as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_READ | KEY_SET_VALUE,
                ptr::null(),
                &mut key,
                ptr::null_mut(),
            )
        };
        assert_eq!(rc, ERROR_SUCCESS);
        let _cleanup = TestKey(root, key);
        let set = |name: &str, value: &str| {
            let bytes = to_wide(value);
            let rc = unsafe {
                RegSetValueExW(
                    key,
                    to_wide(name).as_ptr(),
                    0,
                    REG_SZ,
                    bytes.as_ptr().cast(),
                    (bytes.len() * 2) as u32,
                )
            };
            assert_eq!(rc, ERROR_SUCCESS);
        };
        let get = |name: &str| decode_reg_sz_bytes(&reg_read_raw_value(key, name).unwrap().1);
        let flag = "appsSplitTunnelingEnabled";
        set(flag, "true");
        set("ExceptApps", "preserve");
        set("killSwitchEnabled", "true");
        set("sitesSplitTunnelingEnabled", "true");
        assert!(!apply_pending_app_split(&backend, &pending).unwrap());
        fs::write(&pending, b"invalid").unwrap();
        assert!(apply_pending_app_split(&backend, &pending).is_err());
        fs::write(&pending, b"1\n").unwrap();
        for (gui_running, connected) in [(true, false), (false, true), (true, true)] {
            let session = backend.mock_session.as_mut().unwrap();
            session.gui_running = gui_running;
            session.connected = connected;
            assert!(!apply_pending_app_split(&backend, &pending).unwrap());
            assert!(pending.is_file());
            assert_eq!(get(flag), "true");
        }
        let session = backend.mock_session.as_mut().unwrap();
        session.gui_running = false;
        session.connected = false;
        assert!(apply_pending_app_split(&backend, &pending).unwrap());
        assert_eq!(get(flag), "false");
        assert_eq!(get("ExceptApps"), "preserve");
        assert_eq!(get("killSwitchEnabled"), "true");
        assert_eq!(get("sitesSplitTunnelingEnabled"), "true");
        assert!(!pending.exists());
        set(flag, "true");
        assert!(!apply_pending_app_split(&backend, &pending).unwrap());
        assert_eq!(get(flag), "true");
    }
}
