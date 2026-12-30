use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{c_int, c_uchar, c_void};
use std::fs::{self, OpenOptions};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AppError, Result};
use crate::platform::common::{
    SmbPatchOutcome, build_macos_launch_agent_plist, is_claude_cli_entrypoint, patch_nsmb_conf,
    unpatch_nsmb_conf,
};
use crate::sync::{
    IPV6_PROBE_HOST, IPV6_PROBE_PORT, LIST_FULL_IP, LIST_LITE, MAX_REGISTRY_ENTRIES,
    PlatformBackend, RoutingState, SessionState, SyncOptions, load_string_list, run_self_test,
    run_sync,
};
use crate::util::{
    atomic_write, atomic_write_executable, atomic_write_private, json_bytes, strip_utf8_bom,
};

const APP_DOMAIN: &str = "org.amneziavpn.AmneziaVPN";
const APP_BUNDLE: &str = "/Applications/AmneziaVPN.app";
const PREFS_ROUTE_KEY: &str = "Conf.ExceptSites";
const PREFS_MODE_KEY: &str = "Conf.routeMode";
const PREFS_ENABLED_KEY: &str = "Conf.sitesSplitTunnelingEnabled";
const CLIENT_TRACKING_FILENAME: &str = "protected-client-processes.json";
const MAX_NODE_ARGUMENT_BYTES: usize = 1_048_576;

const PROTECTED_BUNDLES: &[(&str, &[&str])] = &[
    (
        "com.anthropic.claudefordesktop",
        &[
            "Claude",
            "Claude Helper",
            "Claude Helper (GPU)",
            "Claude Helper (Plugin)",
            "Claude Helper (Renderer)",
        ],
    ),
    ("com.openai.chat", &["ChatGPT"]),
    (
        "com.openai.codex",
        &["ChatGPT", "Codex", "Codex (Service)", "Codex (Renderer)"],
    ),
];

// --- CoreFoundation & libproc FFI (zero swiftc / zero Xcode CLT needed!) -----

type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFArrayRef = *const c_void;
type CFNumberRef = *const c_void;
type CFBooleanRef = *const c_void;
type CFIndex = isize;
type CFTypeID = usize;
type CFStringEncoding = u32;
type CFNumberType = CFIndex;
type Boolean = c_uchar;

#[repr(C)]
#[derive(Clone, Copy)]
struct CFRange {
    location: CFIndex,
    length: CFIndex,
}

const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
const K_CF_NUMBER_SINT64_TYPE: CFNumberType = 4;
const K_CF_NUMBER_SINT32_TYPE: CFNumberType = 3;

#[link(name = "CoreFoundation", kind = "framework")]
#[allow(non_upper_case_globals)]
unsafe extern "C" {
    static kCFPreferencesCurrentUser: CFStringRef;
    static kCFPreferencesAnyHost: CFStringRef;
    static kCFBooleanTrue: CFBooleanRef;
    static kCFBooleanFalse: CFBooleanRef;
    static kCFTypeArrayCallBacks: u8;
    static kCFTypeDictionaryKeyCallBacks: u8;
    static kCFTypeDictionaryValueCallBacks: u8;

    fn CFRelease(cf: CFTypeRef);
    fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;
    fn CFStringGetTypeID() -> CFTypeID;
    fn CFDictionaryGetTypeID() -> CFTypeID;
    fn CFArrayGetTypeID() -> CFTypeID;
    fn CFNumberGetTypeID() -> CFTypeID;
    fn CFBooleanGetTypeID() -> CFTypeID;

    fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: CFStringEncoding,
        is_external: Boolean,
    ) -> CFStringRef;
    fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
    fn CFStringGetCharacters(the_string: CFStringRef, range: CFRange, buffer: *mut u16);

    fn CFArrayCreate(
        allocator: CFAllocatorRef,
        values: *const *const c_void,
        num_values: CFIndex,
        callbacks: *const c_void,
    ) -> CFArrayRef;
    fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
    fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> *const c_void;

    fn CFDictionaryCreate(
        allocator: CFAllocatorRef,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: CFIndex,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFDictionaryRef;
    fn CFDictionaryGetCount(the_dict: CFDictionaryRef) -> CFIndex;
    fn CFDictionaryGetKeysAndValues(
        the_dict: CFDictionaryRef,
        keys: *mut *const c_void,
        values: *mut *const c_void,
    );

    fn CFNumberCreate(
        allocator: CFAllocatorRef,
        the_type: CFNumberType,
        value_ptr: *const c_void,
    ) -> CFNumberRef;
    fn CFNumberGetValue(
        number: CFNumberRef,
        the_type: CFNumberType,
        value_ptr: *mut c_void,
    ) -> Boolean;
    fn CFBooleanGetValue(boolean: CFBooleanRef) -> Boolean;

    fn CFPreferencesSynchronize(
        application_id: CFStringRef,
        user_name: CFStringRef,
        host_name: CFStringRef,
    ) -> Boolean;
    fn CFPreferencesCopyAppValue(key: CFStringRef, application_id: CFStringRef) -> CFTypeRef;
    fn CFPreferencesSetAppValue(key: CFStringRef, value: CFTypeRef, application_id: CFStringRef);
}

unsafe extern "C" {
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    fn proc_pidinfo(
        pid: c_int,
        flavor: c_int,
        arg: u64,
        buffer: *mut c_void,
        buffersize: c_int,
    ) -> c_int;
}

struct CfOwned(CFTypeRef);

impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 was created with Create/Copy rule and owned exclusively here.
            unsafe { CFRelease(self.0) };
        }
    }
}

fn cf_string(s: &str) -> Result<CfOwned> {
    // SAFETY: valid byte slice passed to CFStringCreateWithBytes.
    let ptr = unsafe {
        CFStringCreateWithBytes(
            ptr::null(),
            s.as_ptr(),
            s.len() as CFIndex,
            K_CF_STRING_ENCODING_UTF8,
            0,
        )
    };
    if ptr.is_null() {
        return Err(AppError::Update(
            "CFStringCreateWithBytes failed".to_string(),
        ));
    }
    Ok(CfOwned(ptr))
}

unsafe fn cf_string_to_rust(s: CFStringRef) -> Option<String> {
    if s.is_null() || unsafe { CFGetTypeID(s) != CFStringGetTypeID() } {
        return None;
    }
    let len = unsafe { CFStringGetLength(s) };
    if !(0..=1_048_576).contains(&len) {
        return None;
    }
    if len == 0 {
        return Some(String::new());
    }
    let mut utf16 = vec![0u16; len as usize];
    unsafe {
        CFStringGetCharacters(
            s,
            CFRange {
                location: 0,
                length: len,
            },
            utf16.as_mut_ptr(),
        );
    }
    if utf16.contains(&0) {
        return None;
    }
    String::from_utf16(&utf16).ok()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RawMacScalar {
    Bool(bool),
    Int32(i32),
    Int64(i64),
    Str(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawMacSnapshot {
    #[serde(default = "default_raw_mac_version")]
    pub version: u32,
    pub sites_present: bool,
    pub single_string_keys: BTreeSet<String>,
    #[serde(default)]
    pub raw_mode: Option<RawMacScalar>,
    #[serde(default)]
    pub raw_enabled: Option<RawMacScalar>,
    pub state: RoutingState,
}

fn default_raw_mac_version() -> u32 {
    2
}

pub fn cf_read_raw_snapshot(domain: &str) -> Result<RawMacSnapshot> {
    let app = cf_string(domain)?;
    let _ = unsafe {
        CFPreferencesSynchronize(app.0, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)
    };

    let k_sites = cf_string(PREFS_ROUTE_KEY)?;
    let k_mode = cf_string(PREFS_MODE_KEY)?;
    let k_enabled = cf_string(PREFS_ENABLED_KEY)?;

    let mut sites = BTreeMap::new();
    let mut single_string_keys = BTreeSet::new();
    let raw_sites = CfOwned(unsafe { CFPreferencesCopyAppValue(k_sites.0, app.0) });
    let sites_present = !raw_sites.0.is_null();
    if sites_present {
        if unsafe { CFGetTypeID(raw_sites.0) != CFDictionaryGetTypeID() } {
            return Err(AppError::Update(format!(
                "{PREFS_ROUTE_KEY} имеет неожиданный тип CoreFoundation"
            )));
        }
        let count = unsafe { CFDictionaryGetCount(raw_sites.0) };
        if !(0..=16384).contains(&count) {
            return Err(AppError::Update(format!(
                "{PREFS_ROUTE_KEY} содержит подозрительное число ключей: {count}"
            )));
        }
        let n = count as usize;
        let mut keys = vec![ptr::null(); n];
        let mut vals = vec![ptr::null(); n];
        unsafe { CFDictionaryGetKeysAndValues(raw_sites.0, keys.as_mut_ptr(), vals.as_mut_ptr()) };
        for i in 0..n {
            let Some(key_str) = (unsafe { cf_string_to_rust(keys[i]) }) else {
                return Err(AppError::Update(format!(
                    "{PREFS_ROUTE_KEY} содержит нестроковый или повреждённый ключ"
                )));
            };
            let v_ref = vals[i];
            if v_ref.is_null() {
                return Err(AppError::Update(format!(
                    "{PREFS_ROUTE_KEY}[{key_str}] имеет пустой указатель CoreFoundation"
                )));
            }
            let mut list = Vec::new();
            let tid = unsafe { CFGetTypeID(v_ref) };
            if tid == unsafe { CFArrayGetTypeID() } {
                let arr_len = unsafe { CFArrayGetCount(v_ref) };
                for j in 0..arr_len {
                    let item = unsafe { CFArrayGetValueAtIndex(v_ref, j) };
                    let Some(s) = (unsafe { cf_string_to_rust(item) }) else {
                        return Err(AppError::Update(format!(
                            "{PREFS_ROUTE_KEY}[{key_str}] содержит неподдерживаемый элемент массива"
                        )));
                    };
                    list.push(s);
                }
            } else if tid == unsafe { CFStringGetTypeID() } {
                let Some(s) = (unsafe { cf_string_to_rust(v_ref) }) else {
                    return Err(AppError::Update(format!(
                        "{PREFS_ROUTE_KEY}[{key_str}] содержит повреждённую CFString"
                    )));
                };
                list.push(s);
                single_string_keys.insert(key_str.clone());
            } else {
                return Err(AppError::Update(format!(
                    "{PREFS_ROUTE_KEY}[{key_str}] имеет неподдерживаемый тип CoreFoundation"
                )));
            }
            sites.insert(key_str, list);
        }
    }

    let raw_mode_cf = CfOwned(unsafe { CFPreferencesCopyAppValue(k_mode.0, app.0) });
    let (mode, raw_mode) = if raw_mode_cf.0.is_null() {
        (None, None)
    } else {
        let tid = unsafe { CFGetTypeID(raw_mode_cf.0) };
        if tid == unsafe { CFNumberGetTypeID() } {
            let mut val: i64 = 0;
            let ok = unsafe {
                CFNumberGetValue(
                    raw_mode_cf.0,
                    K_CF_NUMBER_SINT64_TYPE,
                    (&mut val as *mut i64).cast(),
                )
            };
            if ok != 0 {
                let scalar = if let Ok(v32) = i32::try_from(val) {
                    RawMacScalar::Int32(v32)
                } else {
                    RawMacScalar::Int64(val)
                };
                (i32::try_from(val).ok(), Some(scalar))
            } else {
                return Err(AppError::Update(
                    "Не удалось прочитать CFNumber Conf.routeMode".to_string(),
                ));
            }
        } else if tid == unsafe { CFStringGetTypeID() } {
            let s = unsafe { cf_string_to_rust(raw_mode_cf.0) }.ok_or_else(|| {
                AppError::Update("Повреждённая строка Conf.routeMode".to_string())
            })?;
            (s.trim().parse::<i32>().ok(), Some(RawMacScalar::Str(s)))
        } else if tid == unsafe { CFBooleanGetTypeID() } {
            let b = unsafe { CFBooleanGetValue(raw_mode_cf.0) != 0 };
            (Some(i32::from(b)), Some(RawMacScalar::Bool(b)))
        } else {
            return Err(AppError::Update(
                "Conf.routeMode имеет неподдерживаемый тип CoreFoundation".to_string(),
            ));
        }
    };

    let raw_enabled_cf = CfOwned(unsafe { CFPreferencesCopyAppValue(k_enabled.0, app.0) });
    let (enabled, raw_enabled) = if raw_enabled_cf.0.is_null() {
        (None, None)
    } else {
        let tid = unsafe { CFGetTypeID(raw_enabled_cf.0) };
        if tid == unsafe { CFBooleanGetTypeID() } {
            let b = unsafe { CFBooleanGetValue(raw_enabled_cf.0) != 0 };
            (Some(b), Some(RawMacScalar::Bool(b)))
        } else if tid == unsafe { CFNumberGetTypeID() } {
            let mut val: i64 = 0;
            let ok = unsafe {
                CFNumberGetValue(
                    raw_enabled_cf.0,
                    K_CF_NUMBER_SINT64_TYPE,
                    (&mut val as *mut i64).cast(),
                )
            };
            if ok != 0 {
                let scalar = if let Ok(v32) = i32::try_from(val) {
                    RawMacScalar::Int32(v32)
                } else {
                    RawMacScalar::Int64(val)
                };
                (Some(val != 0), Some(scalar))
            } else {
                return Err(AppError::Update(
                    "Не удалось прочитать CFNumber Conf.sitesSplitTunnelingEnabled".to_string(),
                ));
            }
        } else if tid == unsafe { CFStringGetTypeID() } {
            let s = unsafe { cf_string_to_rust(raw_enabled_cf.0) }.ok_or_else(|| {
                AppError::Update("Повреждённая строка Conf.sitesSplitTunnelingEnabled".to_string())
            })?;
            let parsed = match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            };
            (parsed, Some(RawMacScalar::Str(s)))
        } else {
            return Err(AppError::Update(
                "Conf.sitesSplitTunnelingEnabled имеет неподдерживаемый тип CoreFoundation"
                    .to_string(),
            ));
        }
    };

    Ok(RawMacSnapshot {
        version: 2,
        sites_present,
        single_string_keys,
        raw_mode,
        raw_enabled,
        state: RoutingState {
            sites,
            mode,
            enabled,
        },
    })
}

pub fn cf_read_routing_state(domain: &str) -> Result<RoutingState> {
    Ok(cf_read_raw_snapshot(domain)?.state)
}

unsafe fn set_raw_mac_scalar(
    key: CFStringRef,
    app: CFStringRef,
    scalar: Option<&RawMacScalar>,
) -> Result<()> {
    match scalar {
        None => unsafe { CFPreferencesSetAppValue(key, ptr::null(), app) },
        Some(RawMacScalar::Bool(true)) => unsafe {
            CFPreferencesSetAppValue(key, kCFBooleanTrue, app)
        },
        Some(RawMacScalar::Bool(false)) => unsafe {
            CFPreferencesSetAppValue(key, kCFBooleanFalse, app)
        },
        Some(RawMacScalar::Int32(v)) => {
            let val: i32 = *v;
            let cf_num = CfOwned(unsafe {
                CFNumberCreate(
                    ptr::null(),
                    K_CF_NUMBER_SINT32_TYPE,
                    (&val as *const i32).cast(),
                )
            });
            if cf_num.0.is_null() {
                return Err(AppError::Update("CFNumberCreate failed".to_string()));
            }
            unsafe { CFPreferencesSetAppValue(key, cf_num.0, app) };
        }
        Some(RawMacScalar::Int64(v)) => {
            let val: i64 = *v;
            let cf_num = CfOwned(unsafe {
                CFNumberCreate(
                    ptr::null(),
                    K_CF_NUMBER_SINT64_TYPE,
                    (&val as *const i64).cast(),
                )
            });
            if cf_num.0.is_null() {
                return Err(AppError::Update("CFNumberCreate failed".to_string()));
            }
            unsafe { CFPreferencesSetAppValue(key, cf_num.0, app) };
        }
        Some(RawMacScalar::Str(s)) => {
            let cf_s = cf_string(s)?;
            unsafe { CFPreferencesSetAppValue(key, cf_s.0, app) };
        }
    }
    Ok(())
}

pub fn cf_write_raw_snapshot(domain: &str, snap: &RawMacSnapshot) -> Result<()> {
    if snap.state.sites.len() > 16_384 {
        return Err(AppError::Update(format!(
            "refusing suspicious ExceptSites count: {}",
            snap.state.sites.len()
        )));
    }
    let app = cf_string(domain)?;
    let k_sites = cf_string(PREFS_ROUTE_KEY)?;
    let k_mode = cf_string(PREFS_MODE_KEY)?;
    let k_enabled = cf_string(PREFS_ENABLED_KEY)?;

    if snap.sites_present {
        let mut owned_keys = Vec::with_capacity(snap.state.sites.len());
        let mut owned_vals = Vec::with_capacity(snap.state.sites.len());
        let mut raw_key_ptrs = Vec::with_capacity(snap.state.sites.len());
        let mut raw_val_ptrs = Vec::with_capacity(snap.state.sites.len());

        for (k, values) in &snap.state.sites {
            let cf_k = cf_string(k)?;
            let cf_val = if snap.single_string_keys.contains(k) && values.len() == 1 {
                cf_string(&values[0])?
            } else {
                let mut item_owners = Vec::with_capacity(values.len());
                let mut item_ptrs = Vec::with_capacity(values.len());
                for v in values {
                    let cf_v = cf_string(v)?;
                    item_ptrs.push(cf_v.0);
                    item_owners.push(cf_v);
                }
                let arr_ptr = unsafe {
                    CFArrayCreate(
                        ptr::null(),
                        item_ptrs.as_ptr(),
                        item_ptrs.len() as CFIndex,
                        (&raw const kCFTypeArrayCallBacks).cast::<c_void>(),
                    )
                };
                if arr_ptr.is_null() {
                    return Err(AppError::Update("CFArrayCreate failed".to_string()));
                }
                drop(item_owners);
                CfOwned(arr_ptr)
            };

            raw_key_ptrs.push(cf_k.0);
            raw_val_ptrs.push(cf_val.0);
            owned_keys.push(cf_k);
            owned_vals.push(cf_val);
        }

        let dict_ptr = unsafe {
            CFDictionaryCreate(
                ptr::null(),
                raw_key_ptrs.as_ptr(),
                raw_val_ptrs.as_ptr(),
                raw_key_ptrs.len() as CFIndex,
                (&raw const kCFTypeDictionaryKeyCallBacks).cast::<c_void>(),
                (&raw const kCFTypeDictionaryValueCallBacks).cast::<c_void>(),
            )
        };
        if dict_ptr.is_null() {
            return Err(AppError::Update("CFDictionaryCreate failed".to_string()));
        }
        let cf_dict = CfOwned(dict_ptr);
        drop(owned_keys);
        drop(owned_vals);

        unsafe { CFPreferencesSetAppValue(k_sites.0, cf_dict.0, app.0) };
    } else {
        unsafe { CFPreferencesSetAppValue(k_sites.0, ptr::null(), app.0) };
    }

    let eff_mode = snap
        .raw_mode
        .clone()
        .or_else(|| snap.state.mode.map(RawMacScalar::Int32));
    unsafe { set_raw_mac_scalar(k_mode.0, app.0, eff_mode.as_ref()) }?;

    let eff_enabled = snap
        .raw_enabled
        .clone()
        .or_else(|| snap.state.enabled.map(RawMacScalar::Bool));
    unsafe { set_raw_mac_scalar(k_enabled.0, app.0, eff_enabled.as_ref()) }?;

    let ok = unsafe {
        CFPreferencesSynchronize(app.0, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)
    };
    if ok == 0 {
        return Err(AppError::Update(
            "CFPreferencesSynchronize failed".to_string(),
        ));
    }
    Ok(())
}

pub fn cf_write_routing_state(domain: &str, state: &RoutingState) -> Result<()> {
    if state.sites.len() > MAX_REGISTRY_ENTRIES {
        return Err(AppError::Update(format!(
            "refusing suspicious ExceptSites count: {}",
            state.sites.len()
        )));
    }
    let existing = cf_read_raw_snapshot(domain)?;
    let preserved_single_keys = existing
        .single_string_keys
        .into_iter()
        .filter(|k| state.sites.get(k).is_some_and(|vals| vals.len() == 1))
        .collect();
    cf_write_raw_snapshot(
        domain,
        &RawMacSnapshot {
            version: 2,
            sites_present: true,
            single_string_keys: preserved_single_keys,
            raw_mode: state.mode.map(RawMacScalar::Int32),
            raw_enabled: state.enabled.map(RawMacScalar::Bool),
            state: state.clone(),
        },
    )
}

fn export_preferences_plist() -> Result<plist::Dictionary> {
    let out = Command::new("/usr/bin/defaults")
        .args(["export", APP_DOMAIN, "-"])
        .output()?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::Update(format!(
            "не удалось экспортировать Preferences AmneziaVPN: {}",
            msg.trim()
        )));
    }
    let val: plist::Value = plist::from_bytes(&out.stdout).map_err(|_| {
        AppError::Update("Preferences AmneziaVPN не являются валидным plist".to_string())
    })?;
    val.into_dictionary().ok_or_else(|| {
        AppError::Update("Preferences AmneziaVPN имеют неожиданный формат".to_string())
    })
}

// --- macOS Process Inspection ------------------------------------------------

fn pgrep_exact(name: &str) -> Result<Vec<u32>> {
    pgrep_exact_inner(name, false)
}

fn pgrep_exact_current_user(name: &str) -> Result<Vec<u32>> {
    pgrep_exact_inner(name, true)
}

fn pgrep_exact_inner(name: &str, current_user_only: bool) -> Result<Vec<u32>> {
    let mut cmd = Command::new("/usr/bin/pgrep");
    if current_user_only {
        let uid = unsafe { libc::getuid() };
        cmd.args(["-u", &uid.to_string()]);
    }
    let out = cmd.args(["-x", name]).output()?;
    let code = out.status.code().unwrap_or(2);
    if code != 0 && code != 1 {
        return Err(AppError::Update(format!(
            "pgrep не смог проверить процесс {name}"
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .collect())
}

#[derive(Debug, Clone)]
struct MacProcess {
    pid: u32,
    ppid: u32,
    uid: u32,
    comm: String,
}

fn snapshot_mac_processes() -> Result<HashMap<u32, MacProcess>> {
    let out = Command::new("/bin/ps")
        .args(["-ww", "-axo", "pid=,ppid=,uid=,comm="])
        .output()
        .map_err(|_| {
            AppError::Update("не удалось проверить процессы Claude/ChatGPT".to_string())
        })?;
    if !out.status.success() {
        return Err(AppError::Update(
            "не удалось проверить процессы Claude/ChatGPT".to_string(),
        ));
    }
    let mut map = HashMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        // split_whitespace first 3 numbers, preserving full command path with spaces
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 4 {
            return Err(AppError::Update(
                "получен неверный список процессов Claude/ChatGPT".to_string(),
            ));
        }
        let pid: u32 = tokens[0]
            .parse()
            .map_err(|_| AppError::Update("invalid pid".to_string()))?;
        let ppid: u32 = tokens[1]
            .parse()
            .map_err(|_| AppError::Update("invalid ppid".to_string()))?;
        let uid: u32 = tokens[2]
            .parse()
            .map_err(|_| AppError::Update("invalid uid".to_string()))?;

        // Extract exact comm substring after the 3rd numeric token
        let mut rest = trimmed;
        for _ in 0..3 {
            rest = rest.trim_start();
            let end_num = rest
                .find(char::is_whitespace)
                .ok_or_else(|| AppError::Update("malformed ps row".to_string()))?;
            rest = &rest[end_num..];
        }
        let comm = rest.trim_start().to_string();
        map.insert(
            pid,
            MacProcess {
                pid,
                ppid,
                uid,
                comm,
            },
        );
    }
    Ok(map)
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: kill(pid, 0) only probes process existence/permissions without sending a signal.
    unsafe { libc::kill(pid as i32, 0) == 0 || *libc::__error() == libc::EPERM }
}

pub fn pid_executable_path(pid: u32) -> Result<Option<PathBuf>> {
    let mut buf = vec![0u8; 4096];
    let rc = unsafe { proc_pidpath(pid as c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if rc <= 0 {
        if !is_pid_alive(pid) {
            return Ok(None);
        }
        return Err(AppError::Update(
            "не удалось проверить executable Claude/ChatGPT; закройте клиент вручную".to_string(),
        ));
    }
    let slice = &buf[..rc as usize];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    use std::os::unix::ffi::OsStrExt;
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(&slice[..end]));
    Ok(Some(path.canonicalize().unwrap_or(path)))
}

#[repr(C)]
struct ProcBsdInfo {
    identity: [u32; 12],
    _names: [u8; 48],
    _stats: [u32; 6],
    start_seconds: u64,
    start_microseconds: u64,
}

fn pid_start_identity(pid: u32) -> Result<(u32, u64, u64)> {
    let mut info = ProcBsdInfo {
        identity: [0; 12],
        _names: [0; 48],
        _stats: [0; 6],
        start_seconds: 0,
        start_microseconds: 0,
    };
    let expected_size = std::mem::size_of::<ProcBsdInfo>() as c_int;
    let rc = unsafe {
        proc_pidinfo(
            pid as c_int,
            3, // PROC_PIDTBSDINFO
            0,
            (&mut info as *mut ProcBsdInfo).cast(),
            expected_size,
        )
    };
    let my_uid = unsafe { libc::getuid() };
    if rc != expected_size || info.identity[3] != pid || info.identity[5] != my_uid {
        return Err(AppError::Update(
            "не удалось проверить время запуска процесса клиента".to_string(),
        ));
    }
    Ok((
        info.identity[5],
        info.start_seconds,
        info.start_microseconds,
    ))
}

fn node_process_arguments(pid: u32) -> Result<Option<Vec<String>>> {
    let mut mib: [c_int; 3] = [1, 49, pid as c_int]; // CTL_KERN, KERN_PROCARGS2, pid
    let mut size: usize = 0;
    let rc1 = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            ptr::null_mut(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if rc1 != 0 {
        if !is_pid_alive(pid) {
            return Ok(None);
        }
        return Err(AppError::Update(
            "не удалось проверить Node-клиент; закройте Claude CLI вручную".to_string(),
        ));
    }
    if size <= 4 || size > MAX_NODE_ARGUMENT_BYTES {
        return Err(AppError::Update(
            "не удалось проверить Node-клиент; закройте Claude CLI вручную".to_string(),
        ));
    }
    let mut buf = vec![0u8; size];
    let rc2 = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 {
        if !is_pid_alive(pid) {
            return Ok(None);
        }
        return Err(AppError::Update(
            "не удалось проверить Node-клиент; закройте Claude CLI вручную".to_string(),
        ));
    }
    if size <= 4 {
        return Err(AppError::Update(
            "не удалось проверить Node-клиент; закройте Claude CLI вручную".to_string(),
        ));
    }
    let data = &buf[..size];
    let argc = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
    if !(1..=16384).contains(&argc) {
        return Err(AppError::Update(
            "не удалось проверить аргументы Node-клиента".to_string(),
        ));
    }
    let Some(first_nul) = data[4..].iter().position(|&b| b == 0).map(|i| i + 4) else {
        return Err(AppError::Update(
            "не удалось разобрать аргументы Node-клиента".to_string(),
        ));
    };
    let mut pos = first_nul + 1;
    while pos < data.len() && data[pos] == 0 {
        pos += 1;
    }
    let mut args: Vec<String> = Vec::with_capacity(argc as usize);
    let mut cur = pos;
    for _ in 0..(argc as usize) {
        let Some(rel_nul) = data[cur..].iter().position(|&b| b == 0) else {
            return Err(AppError::Update(
                "обрезанный буфер аргументов Node-клиента".to_string(),
            ));
        };
        args.push(String::from_utf8_lossy(&data[cur..cur + rel_nul]).into_owned());
        cur += rel_nul + 1;
    }
    Ok(Some(args))
}

fn pid_working_directory(pid: u32) -> Result<Option<PathBuf>> {
    let out = Command::new("/usr/sbin/lsof")
        .args(["-a", "-p", &pid.to_string(), "-d", "cwd", "-Fn"])
        .output()
        .map_err(|_| {
            AppError::Update(
                "не удалось проверить путь Claude CLI; закройте его вручную".to_string(),
            )
        })?;
    if !out.status.success() {
        if !is_pid_alive(pid) {
            return Ok(None);
        }
        return Err(AppError::Update(
            "не удалось проверить путь Claude CLI; закройте его вручную".to_string(),
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let paths: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix('n'))
        .collect();
    if paths.len() == 1 && Path::new(paths[0]).is_absolute() {
        Ok(Some(PathBuf::from(paths[0])))
    } else if !is_pid_alive(pid) {
        Ok(None)
    } else {
        Err(AppError::Update(
            "не удалось проверить путь Claude CLI; закройте его вручную".to_string(),
        ))
    }
}

fn is_node_claude_cli(pid: u32) -> Result<bool> {
    let Some(args) = node_process_arguments(pid)? else {
        return Ok(false);
    };
    let mut cached_cwd: Option<Option<PathBuf>> = None;
    for arg in args.iter().skip(1) {
        if arg.starts_with('-') {
            continue;
        }
        let p = Path::new(arg);
        let base_dir = if p.is_absolute() {
            None
        } else {
            if cached_cwd.is_none() {
                cached_cwd = Some(pid_working_directory(pid)?);
            }
            match cached_cwd.as_ref().unwrap() {
                Some(dir) => Some(dir.as_path()),
                None => return Ok(false),
            }
        };
        if is_claude_cli_entrypoint(arg, base_dir) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn app_bundle_root(path: &Path) -> Option<PathBuf> {
    let comps: Vec<_> = path.components().collect();
    for i in 0..comps.len().saturating_sub(1) {
        let part = comps[i].as_os_str().to_string_lossy();
        let next = comps[i + 1].as_os_str().to_string_lossy();
        if part.ends_with(".app") && next == "Contents" {
            let mut root = PathBuf::new();
            for c in &comps[..=i] {
                root.push(c.as_os_str());
            }
            return Some(root);
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrackedMacClient {
    pid: u32,
    uid: u32,
    start: [u64; 2],
}

pub struct MacosBackend;

struct FlockGuard {
    _state_file: fs::File,
    _global_file: Option<fs::File>,
}

impl PlatformBackend for MacosBackend {
    fn platform_name(&self) -> &'static str {
        "macOS"
    }

    fn default_list_url(&self, lite: bool) -> &'static str {
        if lite { LIST_LITE } else { LIST_FULL_IP }
    }

    fn uses_domain_compaction(&self) -> bool {
        false
    }

    fn default_local_subnets(&self) -> bool {
        false
    }

    fn default_state_dir(&self) -> PathBuf {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("Library")
            .join("Application Support")
            .join("AmneziaRouteSync")
    }

    fn managed_filename(&self) -> &'static str {
        "managed-cidrs.json"
    }

    fn journal_filename(&self) -> &'static str {
        ".route-transaction.json"
    }

    fn acquire_lock(&self, state_dir: &Path) -> Result<Option<Box<dyn std::any::Any>>> {
        let existed = state_dir.exists();
        fs::create_dir_all(state_dir)?;
        if !existed {
            let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
        }
        let lock_path = state_dir.join("update.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Ok(None);
        }

        let mut global_file = None;
        let default_dir = self.default_state_dir();
        if default_dir != state_dir {
            let def_existed = default_dir.exists();
            fs::create_dir_all(&default_dir)?;
            if !def_existed {
                let _ = fs::set_permissions(&default_dir, fs::Permissions::from_mode(0o700));
            }
            let gf = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(default_dir.join("update.lock"))?;
            let rc_g = unsafe { libc::flock(gf.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc_g != 0 {
                return Ok(None);
            }
            global_file = Some(gf);
        }

        Ok(Some(Box::new(FlockGuard {
            _state_file: file,
            _global_file: global_file,
        })))
    }

    fn verify_app_installed(&self) -> Result<String> {
        let bundle = Path::new(APP_BUNDLE);
        if !bundle.is_dir() {
            return Err(AppError::Update(format!("не найдена {APP_BUNDLE}")));
        }
        let info_plist = bundle.join("Contents").join("Info.plist");
        let val = plist::Value::from_file(&info_plist).map_err(|_| {
            AppError::Update("не удалось прочитать Info.plist AmneziaVPN".to_string())
        })?;
        let version = val
            .as_dictionary()
            .and_then(|d| d.get("CFBundleShortVersionString"))
            .and_then(|v| v.as_string())
            .ok_or_else(|| {
                AppError::Update("не удалось определить версию AmneziaVPN".to_string())
            })?;
        let major: u32 = version
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if major != 5 {
            return Err(AppError::Update(format!(
                "AmneziaVPN {version} не поддерживается; ожидается major 5"
            )));
        }
        Ok(version.to_string())
    }

    fn warn_broken_ipv6(&self) {
        let netstat = Command::new("/usr/sbin/netstat")
            .args(["-rn", "-f", "inet6"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let mut utuns = Vec::new();
        for line in netstat.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4
                && matches!(cols[0], "default" | "::/0" | "::/1")
                && !cols[2].contains('I')
            {
                let iface = cols[cols.len() - 1];
                if iface.starts_with("utun") {
                    utuns.push(iface.to_string());
                }
            }
        }
        if utuns.is_empty() {
            return;
        }
        let ifcfg = Command::new("/sbin/ifconfig")
            .arg("-a")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let mut dev = "";
        let mut native_devs = Vec::new();
        for line in ifcfg.lines() {
            if !line.is_empty() && !line.starts_with(char::is_whitespace) {
                dev = line.split(':').next().unwrap_or("");
                continue;
            }
            let stripped = line.trim();
            if !stripped.starts_with("inet6 ") || dev.starts_with("utun") {
                continue;
            }
            if let Some(addr_tok) = stripped.split_whitespace().nth(1) {
                let ip_only = addr_tok.split('%').next().unwrap_or("");
                if ip_only.starts_with('2') || ip_only.starts_with('3') {
                    native_devs.push(dev.to_string());
                }
            }
        }
        if native_devs.is_empty() {
            return;
        }
        if let Ok(ip) = IPV6_PROBE_HOST.parse::<Ipv6Addr>() {
            let target = SocketAddr::V6(SocketAddrV6::new(ip, IPV6_PROBE_PORT, 0, 0));
            if TcpStream::connect_timeout(&target, Duration::from_secs(4)).is_ok() {
                return;
            }
        }
        utuns.sort();
        utuns.dedup();
        println!(
            "ВНИМАНИЕ: IPv6 уходит в туннель ({}) и там не работает ([{IPV6_PROBE_HOST}]:{IPV6_PROBE_PORT} не отвечает).\n  Отключите IPv6 на активном сетевом сервисе: sudo networksetup -setv6off \"Wi-Fi\"",
            utuns.join(", ")
        );
    }

    fn read_routing_state(&self) -> Result<RoutingState> {
        cf_read_routing_state(APP_DOMAIN)
    }

    fn snapshot_raw_settings(&self) -> Result<serde_json::Value> {
        let raw_snap = cf_read_raw_snapshot(APP_DOMAIN)?;
        Ok(serde_json::to_value(&raw_snap)?)
    }

    fn protected_servers_hash(&self) -> Result<String> {
        let dict = export_preferences_plist()?;
        let mut servers_only = plist::Dictionary::new();
        for (k, v) in dict {
            if k.starts_with("Servers.") {
                servers_only.insert(k, v);
            }
        }
        let mut bin_buf = Vec::new();
        plist::to_writer_binary(&mut bin_buf, &plist::Value::Dictionary(servers_only))
            .map_err(|e| AppError::Update(format!("plist hash error: {e}")))?;
        Ok(format!("{:x}", Sha256::digest(&bin_buf)))
    }

    fn write_and_verify_routing_state(&self, desired: &RoutingState, pre_hash: &str) -> Result<()> {
        cf_write_routing_state(APP_DOMAIN, desired)?;
        let verified = cf_read_routing_state(APP_DOMAIN)?;
        if &verified != desired {
            return Err(AppError::Update(
                "routing Preferences после записи не совпали с ожидаемыми".to_string(),
            ));
        }
        if self.protected_servers_hash()? != pre_hash {
            return Err(AppError::Update(
                "запись изменила защищённые настройки серверов".to_string(),
            ));
        }
        Ok(())
    }

    fn restore_raw_settings(&self, snapshot: &serde_json::Value, pre_hash: &str) -> Result<()> {
        if let Ok(raw_snap) = serde_json::from_value::<RawMacSnapshot>(snapshot.clone()) {
            cf_write_raw_snapshot(APP_DOMAIN, &raw_snap)?;
            let verified = cf_read_raw_snapshot(APP_DOMAIN)?;
            if verified != raw_snap {
                return Err(AppError::Update(
                    "routing rollback не восстановил исходное представление Preferences"
                        .to_string(),
                ));
            }
        } else {
            // Совместимость со старым Python-журналом macOS, где значения sites могли быть как массивами, так и одиночными строками.
            let mut single_keys = BTreeSet::new();
            let prev_state: RoutingState = if let Ok(st) =
                serde_json::from_value::<RoutingState>(snapshot.clone())
            {
                st
            } else {
                let obj = snapshot.as_object().ok_or_else(|| {
                    AppError::Update("повреждён legacy macOS snapshot".to_string())
                })?;
                let sites_obj = obj
                    .get("sites")
                    .and_then(|v| v.as_object())
                    .ok_or_else(|| {
                        AppError::Update("нет объекта sites в legacy macOS snapshot".to_string())
                    })?;
                let mut parsed_sites = BTreeMap::new();
                for (k, v) in sites_obj {
                    if let Some(s) = v.as_str() {
                        single_keys.insert(k.clone());
                        parsed_sites.insert(k.clone(), vec![s.to_string()]);
                    } else if let Some(arr) = v.as_array() {
                        let mut vec_s = Vec::with_capacity(arr.len());
                        for it in arr {
                            let s = it.as_str().ok_or_else(|| {
                                AppError::Update(
                                    "нестроковый элемент в legacy macOS snapshot".to_string(),
                                )
                            })?;
                            vec_s.push(s.to_string());
                        }
                        parsed_sites.insert(k.clone(), vec_s);
                    } else {
                        return Err(AppError::Update(
                            "неподдерживаемый тип элемента sites в legacy macOS snapshot"
                                .to_string(),
                        ));
                    }
                }
                let mode = obj
                    .get("mode")
                    .and_then(|v| v.as_i64())
                    .and_then(|n| i32::try_from(n).ok());
                let enabled = obj.get("enabled").and_then(|v| v.as_bool());
                RoutingState {
                    sites: parsed_sites,
                    mode,
                    enabled,
                }
            };
            let legacy_raw = RawMacSnapshot {
                version: 2,
                sites_present: true,
                single_string_keys: single_keys,
                raw_mode: prev_state.mode.map(RawMacScalar::Int32),
                raw_enabled: prev_state.enabled.map(RawMacScalar::Bool),
                state: prev_state.clone(),
            };
            cf_write_raw_snapshot(APP_DOMAIN, &legacy_raw)?;
            let verified = cf_read_routing_state(APP_DOMAIN)?;
            if verified != prev_state {
                return Err(AppError::Update(
                    "routing rollback не восстановил исходное состояние".to_string(),
                ));
            }
        }
        if self.protected_servers_hash()? != pre_hash {
            return Err(AppError::Update(
                "routing rollback изменил защищённые настройки серверов".to_string(),
            ));
        }
        Ok(())
    }

    fn inspect_session(&self, server_index_override: i32) -> Result<SessionState> {
        let gui_running = !pgrep_exact_current_user("AmneziaVPN")?.is_empty();
        let connected = !pgrep_exact("amneziawg-go")?.is_empty();
        let prefs = match export_preferences_plist() {
            Ok(p) => p,
            Err(err) if (gui_running || connected) && server_index_override < 0 => return Err(err),
            Err(_) => Default::default(),
        };
        let auto_connect = prefs
            .get("Conf.autoConnect")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        let default_idx = prefs
            .get("Servers.defaultServerIndex")
            .and_then(|v| v.as_signed_integer())
            .map(|n| n as i32)
            .unwrap_or(0);
        Ok(SessionState {
            gui_running,
            connected,
            auto_connect,
            server_index: if server_index_override >= 0 {
                server_index_override
            } else {
                default_idx
            },
        })
    }

    fn validate_session_for_mutation(
        &self,
        session: &SessionState,
        no_restart: bool,
    ) -> Result<()> {
        if no_restart && (session.gui_running || session.connected) {
            return Err(AppError::Update(
                "Указан --no-restart, но AmneziaVPN сейчас запущена или подключена.".to_string(),
            ));
        }
        if !session.gui_running && session.connected {
            return Err(AppError::Update(
                "AmneziaWG активен без GUI; безопасная запись Preferences невозможна".to_string(),
            ));
        }
        if session.gui_running && !session.connected {
            return Err(AppError::Update(
                "AmneziaVPN открыта без обнаруженного AmneziaWG-туннеля; обновление отложено до закрытия GUI или подключения AmneziaWG"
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
        if keep_clients_open && allow_reconnect {
            return Ok(());
        }
        let my_uid = unsafe { libc::getuid() };
        let my_pid = std::process::id();
        let procs = snapshot_mac_processes()?;

        let known_names: HashSet<&str> = PROTECTED_BUNDLES
            .iter()
            .flat_map(|(_, names)| names.iter().copied())
            .collect();

        let mut bundle_ids = HashSet::new();
        let mut client_pids = HashSet::new();

        for p in procs.values() {
            if p.uid != my_uid {
                continue;
            }
            let cmd_path = Path::new(&p.comm);
            let cmd_name = cmd_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&p.comm);
            if cmd_name == "claude" {
                return Err(AppError::Update(
                    "Claude CLI работает; закройте его вручную перед обновлением".to_string(),
                ));
            }
            let cand_root = app_bundle_root(cmd_path);
            let is_known_name = known_names.contains(cmd_name)
                || cand_root
                    .as_ref()
                    .and_then(|r| r.file_stem())
                    .and_then(|s| s.to_str())
                    .is_some_and(|st| known_names.contains(st));
            if cand_root.is_none() && !is_known_name && cmd_name != "node" {
                continue;
            }
            let Some(exe) = pid_executable_path(p.pid)? else {
                continue;
            };
            if let Some(root) = app_bundle_root(&exe) {
                let bid = plist::Value::from_file(root.join("Contents").join("Info.plist"))
                    .ok()
                    .and_then(|v| {
                        v.as_dictionary()
                            .and_then(|d| d.get("CFBundleIdentifier"))
                            .and_then(|s| s.as_string())
                            .map(String::from)
                    });
                if let Some(b_str) =
                    bid.filter(|b| PROTECTED_BUNDLES.iter().any(|(id, _)| *id == b))
                {
                    bundle_ids.insert(b_str);
                    client_pids.insert(p.pid);
                    continue;
                }
                if is_known_name {
                    return Err(AppError::Update(
                        "не удалось проверить identity Claude/ChatGPT; закройте клиент вручную"
                            .to_string(),
                    ));
                }
            } else if is_known_name {
                return Err(AppError::Update(
                    "не удалось проверить identity Claude/ChatGPT; закройте клиент вручную"
                        .to_string(),
                ));
            } else if exe.file_name().and_then(|s| s.to_str()) == Some("node")
                && is_node_claude_cli(p.pid)?
            {
                return Err(AppError::Update(
                    "Claude CLI работает; закройте его вручную перед обновлением".to_string(),
                ));
            }
        }

        let tracking_path = state_dir.join(CLIENT_TRACKING_FILENAME);
        let mut tracked: HashMap<u32, (u32, u64, u64)> = if tracking_path.exists() {
            let raw = fs::read_to_string(&tracking_path)?;
            let records: Vec<TrackedMacClient> = serde_json::from_str(strip_utf8_bom(&raw))
                .map_err(|_| {
                    AppError::Update(
                        "повреждён список дочерних процессов Claude/ChatGPT; обновление отменено"
                            .to_string(),
                    )
                })?;
            records
                .into_iter()
                .filter(|r| {
                    procs.get(&r.pid).is_some_and(|p| p.uid == my_uid)
                        && pid_start_identity(r.pid)
                            .is_ok_and(|id| id == (r.uid, r.start[0], r.start[1]))
                })
                .map(|r| (r.pid, (r.uid, r.start[0], r.start[1])))
                .collect()
        } else {
            HashMap::new()
        };

        let mut tree: HashSet<u32> = client_pids
            .union(&tracked.keys().copied().collect())
            .copied()
            .collect();
        loop {
            let mut added = false;
            for p in procs.values() {
                if p.uid == my_uid && tree.contains(&p.ppid) && !tree.contains(&p.pid) {
                    tree.insert(p.pid);
                    if let Ok(id) = pid_start_identity(p.pid) {
                        tracked.insert(p.pid, id);
                    }
                    added = true;
                }
            }
            if !added {
                break;
            }
        }

        // Проверка предков самого обновлятора по полному дереву клиентов и их потомков
        let mut cursor = my_pid;
        let mut visited = HashSet::new();
        while let Some(row) = procs.get(&cursor) {
            if !visited.insert(cursor) {
                break;
            }
            if tree.contains(&cursor) {
                return Err(AppError::Update(
                    "amnezia-route-sync запущен из Claude/ChatGPT; используйте отдельный Терминал"
                        .to_string(),
                ));
            }
            if row.ppid == 0 {
                break;
            }
            cursor = row.ppid;
        }
        if !tracked.is_empty() {
            let list: Vec<TrackedMacClient> = tracked
                .iter()
                .map(|(&pid, &(u, s0, s1))| TrackedMacClient {
                    pid,
                    uid: u,
                    start: [s0, s1],
                })
                .collect();
            atomic_write_private(&tracking_path, &json_bytes(&list)?)?;
        }

        let mut sorted_bundles: Vec<String> = bundle_ids.into_iter().collect();
        sorted_bundles.sort();
        for bid in sorted_bundles {
            let script = format!(
                "if application id \"{bid}\" is running then tell application id \"{bid}\" to quit"
            );
            let out = Command::new("/usr/bin/osascript")
                .args(["-e", &script])
                .output()
                .map_err(|_| {
                    AppError::Update("Claude/ChatGPT не закрылись; обновление отменено".to_string())
                })?;
            if !out.status.success() {
                return Err(AppError::Update(
                    "Claude/ChatGPT отказались закрыться; обновление отменено".to_string(),
                ));
            }
        }

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if self
                .assert_privacy_clients_stopped(state_dir, keep_clients_open, allow_reconnect)
                .is_ok()
            {
                let _ = fs::remove_file(&tracking_path);
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(AppError::Update(
                    "Claude/ChatGPT или их дочерние процессы ещё работают; обновление отменено"
                        .to_string(),
                ));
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
        if keep_clients_open && allow_reconnect {
            return Ok(());
        }
        let my_uid = unsafe { libc::getuid() };
        let procs = snapshot_mac_processes()?;
        let known_names: HashSet<&str> = PROTECTED_BUNDLES
            .iter()
            .flat_map(|(_, names)| names.iter().copied())
            .collect();
        for p in procs.values() {
            if p.uid != my_uid {
                continue;
            }
            let cmd_name = Path::new(&p.comm)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&p.comm);
            if cmd_name == "claude"
                || known_names.contains(cmd_name)
                || (cmd_name == "node" && is_node_claude_cli(p.pid)?)
            {
                return Err(AppError::SessionChanged(
                    "Claude/ChatGPT запущены во время обновления; операция отменена".to_string(),
                ));
            }
        }
        let tracking_path = state_dir.join(CLIENT_TRACKING_FILENAME);
        if tracking_path.exists() {
            let raw = fs::read_to_string(&tracking_path)?;
            let records: Vec<TrackedMacClient> = serde_json::from_str(strip_utf8_bom(&raw))?;
            if records.iter().any(|r| {
                procs.get(&r.pid).is_some_and(|p| p.uid == my_uid)
                    && pid_start_identity(r.pid)
                        .is_ok_and(|id| id == (r.uid, r.start[0], r.start[1]))
            }) {
                return Err(AppError::SessionChanged(
                    "Дочерние процессы Claude/ChatGPT ещё работают".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn assert_amnezia_stopped(
        &self,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()> {
        self.assert_privacy_clients_stopped(state_dir, keep_clients_open, allow_reconnect)?;
        if !pgrep_exact("AmneziaVPN")?.is_empty() || !pgrep_exact("amneziawg-go")?.is_empty() {
            return Err(AppError::SessionChanged(
                "AmneziaVPN запущена во время записи; запись или rollback отложены, работающее приложение не отключается"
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
        let gui_pids = pgrep_exact_current_user("AmneziaVPN")?;
        let tun_running = !pgrep_exact("amneziawg-go")?.is_empty();
        if gui_pids.is_empty() == session.gui_running || tun_running != session.connected {
            return Err(AppError::SessionChanged(
                "состояние AmneziaVPN изменилось во время подготовки; повторите запуск".to_string(),
            ));
        }
        if !allow_reconnect {
            return Err(AppError::UpdateDeferred(
                "Обновление отложено: AmneziaVPN или туннель работают.".to_string(),
            ));
        }
        self.assert_privacy_clients_stopped(state_dir, keep_clients_open, allow_reconnect)?;
        if tun_running && gui_pids.is_empty() {
            return Err(AppError::Update(
                "AmneziaWG активен без GUI; безопасная запись Preferences невозможна".to_string(),
            ));
        }
        for pid in gui_pids {
            let _ = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if pgrep_exact_current_user("AmneziaVPN")?.is_empty()
                && pgrep_exact("amneziawg-go")?.is_empty()
            {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(250));
        }
        Err(AppError::Update(
            "AmneziaVPN или AmneziaWG не завершились за 20 секунд; Preferences не изменены"
                .to_string(),
        ))
    }

    fn restore_amnezia(&self, session: &SessionState) -> Result<()> {
        if !session.gui_running {
            return Ok(());
        }
        let gui_running = !pgrep_exact_current_user("AmneziaVPN")?.is_empty();
        let tun_running = !pgrep_exact("amneziawg-go")?.is_empty();
        if gui_running && (!session.connected || tun_running) {
            return Ok(());
        }
        let mut cmd = Command::new("/usr/bin/open");
        cmd.args(["-a", "AmneziaVPN"]);
        if session.connected && !session.auto_connect {
            cmd.args(["--args", "--connect", &session.server_index.to_string()]);
        }
        let out = cmd.output()?;
        if !out.status.success() {
            return Err(AppError::Update(format!(
                "настройки записаны, но AmneziaVPN не запустилась: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let gui_deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < gui_deadline {
            if !pgrep_exact("AmneziaVPN")?.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        if pgrep_exact("AmneziaVPN")?.is_empty() {
            return Err(AppError::Update(
                "настройки записаны, но процесс AmneziaVPN не появился за 20 секунд".to_string(),
            ));
        }
        if session.connected {
            let tun_deadline = Instant::now() + Duration::from_secs(40);
            while Instant::now() < tun_deadline {
                if !pgrep_exact("amneziawg-go")?.is_empty() {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(250));
            }
            return Err(AppError::Update(
                "настройки записаны, но AmneziaWG не переподключился за 40 секунд".to_string(),
            ));
        }
        Ok(())
    }

    fn notify_deferred(&self, import_path: &Path) {
        let message = "VPN включён, поэтому новый список RU Direct отложен (ваши ручные записи сохранены в файле). Можно импортировать файл вручную в Раздельном туннелировании.";
        let script = format!(
            "display notification {:?} with title \"Amnezia RU Direct\" subtitle {:?}",
            message,
            import_path.to_string_lossy()
        );
        let _ = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output();
    }
}

pub fn run_smb_disable() -> Result<()> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| AppError::Update("Не задан HOME".to_string()))?;
    let smb_conf = home.join("Library").join("Preferences").join("nsmb.conf");
    let existing = match fs::read_to_string(&smb_conf) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(AppError::Update(format!(
                "не удалось прочитать {}: {e}",
                smb_conf.display()
            )));
        }
    };
    match patch_nsmb_conf(existing.as_deref()) {
        SmbPatchOutcome::AlreadyConfiguredByUser => {
            println!(
                "SMB multichannel: в {} уже задан mc_on — оставлен как есть",
                smb_conf.display()
            );
        }
        SmbPatchOutcome::AlreadyPatchedByUs => {
            println!("SMB multichannel уже выключен ({})", smb_conf.display());
        }
        SmbPatchOutcome::Patched(new_text) => {
            atomic_write(&smb_conf, new_text.as_bytes())?;
            let _ = fs::set_permissions(&smb_conf, fs::Permissions::from_mode(0o644));
            println!(
                "SMB multichannel выключен ({}); подключите сетевые диски заново",
                smb_conf.display()
            );
        }
    }
    Ok(())
}

pub fn run_smb_restore() -> Result<()> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| AppError::Update("Не задан HOME".to_string()))?;
    let smb_conf = home.join("Library").join("Preferences").join("nsmb.conf");
    if !smb_conf.exists() {
        return Ok(());
    }
    let existing = fs::read_to_string(&smb_conf)?;
    match unpatch_nsmb_conf(&existing) {
        None => {
            let _ = fs::remove_file(&smb_conf);
        }
        Some(updated) if updated != existing => {
            atomic_write(&smb_conf, updated.as_bytes())?;
            let _ = fs::set_permissions(&smb_conf, fs::Permissions::from_mode(0o644));
        }
        Some(_) => {}
    }
    Ok(())
}

pub fn run_install(sync_opts: &SyncOptions) -> Result<()> {
    let backend = MacosBackend;
    let mut normalized_opts = sync_opts.clone();
    if let Some(ref src) = normalized_opts.source {
        if src.contains(['\r', '\n']) {
            return Err(AppError::Update(
                "Источник не должен содержать переносы строк.".to_string(),
            ));
        }
        if !src.to_ascii_lowercase().starts_with("https://") {
            let abs = Path::new(src)
                .canonicalize()
                .map_err(|_| AppError::Update(format!("Не найден локальный источник: {src}")))?;
            normalized_opts.source = Some(abs.to_string_lossy().into_owned());
        }
    }

    backend.verify_app_installed()?;
    run_self_test(normalized_opts.source.as_deref())?;

    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| AppError::Update("Не задан HOME".to_string()))?;
    let install_dir = backend.default_state_dir();
    let launch_agent = home
        .join("Library")
        .join("LaunchAgents")
        .join("io.github.amnezia-route-sync.plist");
    let target_bin = install_dir.join("amnezia-route-sync");
    let uid = unsafe { libc::getuid() };
    let gui_domain = format!("gui/{uid}");
    let service_target = format!("{gui_domain}/io.github.amnezia-route-sync");

    if let Some(ref custom_state) = normalized_opts.state_dir.clone() {
        fs::create_dir_all(custom_state)?;
        normalized_opts.state_dir = Some(custom_state.canonicalize()?);
    }
    let effective_state_dir = normalized_opts
        .state_dir
        .clone()
        .unwrap_or_else(|| install_dir.clone());

    let mut dry_opts = normalized_opts.clone();
    dry_opts.dry_run = true;
    dry_opts.allow_vpn_reconnect = false;
    dry_opts.keep_clients_open = false;
    run_sync(&backend, &dry_opts)?;
    if normalized_opts.dry_run {
        return Ok(());
    }

    crate::sync::import_repo_protected_ips_if_present(
        normalized_opts.source.as_deref(),
        &effective_state_dir,
    )?;

    let _ = Command::new("launchctl")
        .args(["bootout", &service_target])
        .output();

    // Восстанавливаем старую транзакцию до замены файлов, если была
    if effective_state_dir
        .join(backend.journal_filename())
        .exists()
    {
        let rec = SyncOptions {
            recover_only: true,
            state_dir: normalized_opts.state_dir.clone(),
            ..Default::default()
        };
        run_sync(&backend, &rec)?;
    }

    fs::create_dir_all(&install_dir)?;
    let _ = fs::set_permissions(&install_dir, fs::Permissions::from_mode(0o700));
    if effective_state_dir != install_dir {
        let meta = serde_json::json!({
            "version": 1,
            "state_dir": effective_state_dir.to_string_lossy(),
        });
        atomic_write_private(
            &install_dir.join("install-meta.json"),
            &crate::util::json_bytes(&meta)?,
        )?;
    } else {
        let _ = crate::sync::remove_file_if_exists(&install_dir.join("install-meta.json"));
    }

    let current_exe = std::env::current_exe()?;
    if current_exe != target_bin {
        let bytes = fs::read(&current_exe)?;
        atomic_write_executable(&target_bin, &bytes)?;
        let _ = fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o700));
    }

    // Удаляем устаревшие файлы v2 (Python + Swift helper)
    let _ = fs::remove_file(install_dir.join("update_amnezia_routes.py"));
    let _ = fs::remove_file(install_dir.join("set-amnezia-routes"));

    let mut sync_args = Vec::new();
    sync_args.push(
        if normalized_opts.lite {
            "--lite"
        } else {
            "--full"
        }
        .to_string(),
    );
    if normalized_opts.replace_all {
        sync_args.push("--replace-all".to_string());
    }
    if normalized_opts.with_domains {
        sync_args.push("--with-domains".to_string());
    }
    if let Some(ref src) = normalized_opts.source {
        sync_args.push("--source".to_string());
        sync_args.push(src.clone());
    }
    if let Some(ref st_dir) = normalized_opts.state_dir {
        sync_args.push("--state-dir".to_string());
        sync_args.push(st_dir.to_string_lossy().into_owned());
    }

    let plist_bytes = build_macos_launch_agent_plist(
        &target_bin.to_string_lossy(),
        &sync_args,
        &effective_state_dir
            .join(backend.journal_filename())
            .to_string_lossy(),
        &install_dir.join("launchd.log").to_string_lossy(),
        &install_dir.join("launchd-error.log").to_string_lossy(),
    )?;
    atomic_write_private(&launch_agent, &plist_bytes)?;

    let boot = Command::new("launchctl")
        .args(["bootstrap", &gui_domain, &launch_agent.to_string_lossy()])
        .output()?;
    if !boot.status.success() {
        return Err(AppError::Update(format!(
            "launchctl bootstrap не удался: {}",
            String::from_utf8_lossy(&boot.stderr).trim()
        )));
    }
    let _ = Command::new("launchctl")
        .args(["enable", &service_target])
        .output();

    // Синхронное первичное применение
    run_sync(&backend, &normalized_opts)?;

    if let Err(e) = run_smb_disable() {
        eprintln!("ПРЕДУПРЕЖДЕНИЕ: SMB multichannel не изменён: {e}");
    }

    println!("Установлено: {}", launch_agent.display());
    println!("Клиент: {}", target_bin.display());
    println!("Обновление: раз в неделю, воскресенье 12:00 по местному времени");
    println!("Статус: launchctl print {service_target}");
    Ok(())
}

pub fn run_uninstall() -> Result<()> {
    let backend = MacosBackend;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| AppError::Update("Не задан HOME".to_string()))?;
    let install_dir = backend.default_state_dir();
    let launch_agent = home
        .join("Library")
        .join("LaunchAgents")
        .join("io.github.amnezia-route-sync.plist");
    let uid = unsafe { libc::getuid() };
    let service_target = format!("gui/{uid}/io.github.amnezia-route-sync");

    let _ = Command::new("launchctl")
        .args(["bootout", &service_target])
        .output();

    let custom_state_dir = fs::read_to_string(install_dir.join("install-meta.json"))
        .ok()
        .and_then(|s| {
            serde_json::from_str::<serde_json::Value>(crate::util::strip_utf8_bom(&s)).ok()
        })
        .and_then(|v| {
            v.get("state_dir")
                .and_then(|d| d.as_str())
                .map(PathBuf::from)
        });
    for dir_to_recover in [Some(install_dir.clone()), custom_state_dir]
        .into_iter()
        .flatten()
    {
        let journal_path = dir_to_recover.join(backend.journal_filename());
        if journal_path.exists() {
            let rec = SyncOptions {
                recover_only: true,
                state_dir: Some(dir_to_recover.clone()),
                ..Default::default()
            };
            run_sync(&backend, &rec)?;
        }
        if journal_path.exists() {
            return Err(AppError::Update(
                "Routing recovery не завершён; файлы сохранены".to_string(),
            ));
        }
    }

    let _ = fs::remove_file(&launch_agent);
    if install_dir.exists() {
        fs::remove_dir_all(&install_dir)?;
    }
    let _ = run_smb_restore();

    println!(
        "Автоматизация удалена. Очистите managed-маршруты в интерфейсе AmneziaVPN при необходимости."
    );
    Ok(())
}

pub fn run_status(state_dir_override: Option<&Path>) -> Result<()> {
    let backend = MacosBackend;
    backend.warn_broken_ipv6();
    let state_dir = state_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| backend.default_state_dir());
    let routing = backend.read_routing_state()?;
    let managed = load_string_list(&state_dir.join(backend.managed_filename())).unwrap_or_default();
    let manual_count = crate::sync::count_manual_entries(&routing.sites, &managed);
    let session = backend.inspect_session(-1)?;

    println!("Записей в Conf.ExceptSites: {}", routing.sites.len());
    println!("Conf.routeMode: {:?} (нужно Some(2))", routing.mode);
    println!(
        "Conf.sitesSplitTunnelingEnabled: {:?} (нужно Some(true))",
        routing.enabled
    );
    println!(
        "Записей под управлением amnezia-route-sync: {}",
        managed.len()
    );
    println!("Ручных записей пользователя (сохраняются всегда, включая --lite): {manual_count}");
    println!(
        "GUI запущена: {}; AmneziaWG активен: {}",
        session.gui_running, session.connected
    );

    let status_file = state_dir.join("status.json");
    if status_file.is_file() {
        println!("--- status.json ---");
        println!("{}", fs::read_to_string(&status_file)?.trim());
    } else {
        println!("status.json отсутствует: {}", status_file.display());
    }
    Ok(())
}
