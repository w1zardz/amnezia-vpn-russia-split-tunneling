use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AppError, Result};
use crate::platform::common::{
    apply_linux_conf_routing_state, hash_linux_conf_servers_section,
    parse_linux_conf_routing_state, render_linux_systemd_service, render_linux_systemd_timer,
};
use crate::sync::{
    IPV6_PROBE_HOST, IPV6_PROBE_PORT, LIST_FULL_IP, LIST_LITE, PlatformBackend, RoutingState,
    SessionState, SyncOptions, load_string_list, run_self_test, run_sync,
};
use crate::util::{
    atomic_write, atomic_write_executable, atomic_write_private, json_bytes, strip_utf8_bom,
};

const DAEMON_SOCKETS: [&str; 2] = [
    "/var/run/amneziavpn/daemon.socket",
    "/tmp/amneziavpn.socket",
];

const CLIENT_TRACKING_FILENAME: &str = "protected-client-processes.json";

pub struct LinuxBackend {
    pub conf_path: PathBuf,
}

impl Default for LinuxBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn valid_xdg_dir(var_name: &str) -> Option<PathBuf> {
    std::env::var_os(var_name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn resolve_conf_write_path(conf_path: &Path) -> PathBuf {
    if conf_path.exists() {
        fs::canonicalize(conf_path).unwrap_or_else(|_| conf_path.to_path_buf())
    } else {
        conf_path.to_path_buf()
    }
}

impl LinuxBackend {
    pub fn new() -> Self {
        let config_base = valid_xdg_dir("XDG_CONFIG_HOME")
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        Self {
            conf_path: config_base.join("AmneziaVPN.ORG").join("AmneziaVPN.conf"),
        }
    }
}

struct FlockGuard {
    _state_lock: fs::File,
    _conf_lock: Option<fs::File>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawLinuxConfSnapshot {
    version: u32,
    conf_existed: bool,
    except_sites: Option<String>,
    route_mode: Option<String>,
    split_enabled: Option<String>,
}

fn find_amnezia_binary() -> Option<PathBuf> {
    let candidates = [
        "/opt/AmneziaVPN/client/bin/AmneziaVPN",
        "/opt/AmneziaVPN/AmneziaVPN",
        "/usr/bin/AmneziaVPN",
        "/usr/local/bin/AmneziaVPN",
    ];
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("AmneziaVPN");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct LinuxProc {
    pid: u32,
    ppid: u32,
    uid: u32,
    starttime: u64,
    comm: String,
    exe: Option<PathBuf>,
    cmdline: Vec<String>,
}

fn snapshot_linux_processes() -> Vec<LinuxProc> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let Ok(stat_raw) = fs::read_to_string(proc_dir.join("stat")) else {
            continue;
        };
        let (Some(lparen), Some(rparen)) = (stat_raw.find('('), stat_raw.rfind(')')) else {
            continue;
        };
        let comm = stat_raw[lparen + 1..rparen].to_string();
        let rest_fields: Vec<&str> = stat_raw[rparen + 1..].split_whitespace().collect();
        if rest_fields.len() < 20 {
            continue;
        }
        let ppid = rest_fields[1].parse::<u32>().unwrap_or(0);
        let starttime = rest_fields[19].parse::<u64>().unwrap_or(0);

        let Ok(status_raw) = fs::read_to_string(proc_dir.join("status")) else {
            continue;
        };
        let mut uid = u32::MAX;
        for line in status_raw.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(parsed) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|first| first.parse::<u32>().ok())
                {
                    uid = parsed;
                }
                break;
            }
        }
        if uid == u32::MAX {
            continue;
        }
        let exe = fs::read_link(proc_dir.join("exe")).ok();
        let cmdline = fs::read(proc_dir.join("cmdline"))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        out.push(LinuxProc {
            pid,
            ppid,
            uid,
            starttime,
            comm,
            exe,
            cmdline,
        });
    }
    out
}

fn current_uid() -> u32 {
    // SAFETY: getuid() has no preconditions and never fails.
    unsafe { libc::getuid() }
}

fn query_daemon_socket(command_json: &str) -> Option<serde_json::Value> {
    let my_uid = current_uid();
    for sock_path in DAEMON_SOCKETS {
        let p = Path::new(sock_path);
        if !p.exists() {
            continue;
        }
        let Ok(mut stream) = UnixStream::connect(p) else {
            continue;
        };
        // Verify peer credentials (root or current user) so /tmp socket cannot be spoofed.
        let fd = stream.as_raw_fd();
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: fd is a valid connected Unix domain socket and cred matches SO_PEERCRED layout.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || (cred.uid != 0 && cred.uid != my_uid) {
            continue;
        }

        let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));
        if stream
            .write_all(format!("{command_json}\n").as_bytes())
            .is_err()
        {
            continue;
        }
        let _ = stream.flush();
        let mut reader = BufReader::new(stream.take(65_536));
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) {
            return Some(val);
        }
    }
    None
}

fn is_linux_tunnel_active(procs: &[LinuxProc]) -> bool {
    if procs
        .iter()
        .any(|p| matches!(p.comm.as_str(), "amneziawg-go" | "wireguard-go"))
    {
        return true;
    }
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name == "amn0" || name.starts_with("amnezia") || name.starts_with("awg") {
                let state = fs::read_to_string(entry.path().join("operstate"))
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                if state == "up" || state == "unknown" {
                    return true;
                }
            }
        }
    }
    query_daemon_socket(r#"{"type":"status"}"#)
        .and_then(|reply| reply.get("connected").and_then(|v| v.as_bool()))
        == Some(true)
}

fn is_gui_running(procs: &[LinuxProc]) -> Vec<u32> {
    let uid = current_uid();
    procs
        .iter()
        .filter(|p| {
            p.uid == uid
                && (p.comm == "AmneziaVPN"
                    || p.exe
                        .as_ref()
                        .and_then(|e| e.file_name())
                        .and_then(|n| n.to_str())
                        == Some("AmneziaVPN"))
        })
        .map(|p| p.pid)
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrackedLinuxClient {
    pid: u32,
    uid: u32,
    starttime: u64,
}

fn classify_privacy_client(p: &LinuxProc) -> Option<(&'static str, bool)> {
    let exe_name = p
        .exe
        .as_ref()
        .and_then(|e| e.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or(&p.comm);

    if matches!(exe_name, "claude" | "claude-code") {
        return Some(("claude-cli", false));
    }
    if matches!(exe_name, "node" | "nodejs") {
        let cwd = fs::read_link(format!("/proc/{}/cwd", p.pid)).ok();
        if p.cmdline
            .iter()
            .skip(1)
            .any(|arg| crate::platform::common::is_claude_cli_entrypoint(arg, cwd.as_deref()))
        {
            return Some(("claude-cli", false));
        }
    }
    if matches!(exe_name, "Claude" | "claude-desktop") {
        return Some(("claude-desktop", true));
    }
    if matches!(exe_name, "ChatGPT" | "Codex" | "chatgpt" | "codex") {
        let is_cli = exe_name == "codex"
            && p.cmdline
                .first()
                .is_some_and(|c| !c.contains(".AppImage") && !c.contains("/opt/"));
        return Some(("chatgpt-codex", !is_cli));
    }
    None
}

impl PlatformBackend for LinuxBackend {
    fn platform_name(&self) -> &'static str {
        "Linux"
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
        valid_xdg_dir("XDG_STATE_HOME")
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state"))
            })
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("amnezia-route-sync")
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
        // SAFETY: file.as_raw_fd() is a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Ok(None);
        }

        // Дополнительный глобальный замок на сам целевой AmneziaVPN.conf, чтобы параллельные запуски
        // с разными --state-dir не конкурировали за один конфигурационный файл.
        let mut conf_lock = None;
        let resolved_conf = resolve_conf_write_path(&self.conf_path);
        if let Some(conf_parent) = resolved_conf.parent() {
            if fs::create_dir_all(conf_parent).is_ok() {
                let mut h = Sha256::new();
                h.update(resolved_conf.to_string_lossy().as_bytes());
                let tag = format!("{:x}", h.finalize());
                let global_lock_path =
                    conf_parent.join(format!(".amnezia-route-sync-{}.lock", &tag[..12]));
                let cf = OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(global_lock_path)?;
                let rc_conf = unsafe { libc::flock(cf.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc_conf != 0 {
                    return Ok(None);
                }
                conf_lock = Some(cf);
            }
        }

        Ok(Some(Box::new(FlockGuard {
            _state_lock: file,
            _conf_lock: conf_lock,
        })))
    }

    fn verify_app_installed(&self) -> Result<String> {
        if let Some(bin) = find_amnezia_binary() {
            if let Ok(out) = Command::new(&bin).arg("--version").output() {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    for tok in text.split_whitespace() {
                        if let Some(first) = tok.chars().next() {
                            if first.is_ascii_digit() && tok.contains('.') {
                                if tok.starts_with("5.") {
                                    return Ok(tok.to_string());
                                }
                                return Err(AppError::Update(format!(
                                    "Поддерживается AmneziaVPN major 5, найдена версия {tok}"
                                )));
                            }
                        }
                    }
                }
            }
            return Ok("5.x".to_string());
        }
        if self.conf_path.is_file() {
            return Ok("5.x".to_string());
        }
        Err(AppError::Update(
            "Не найден установленный клиент AmneziaVPN на Linux (/opt/AmneziaVPN или ~/.config/AmneziaVPN.ORG/AmneziaVPN.conf)"
                .to_string(),
        ))
    }

    fn warn_broken_ipv6(&self) {
        let Ok(routes) = fs::read_to_string("/proc/net/ipv6_route") else {
            return;
        };
        let mut tunnel_v6_default = Vec::new();
        for line in routes.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10
                && cols[0] == "00000000000000000000000000000000"
                && (cols[1] == "00" || cols[1] == "01")
            {
                let dev = cols[9];
                if dev.starts_with("amn") || dev.starts_with("awg") || dev.starts_with("tun") {
                    tunnel_v6_default.push(dev.to_string());
                }
            }
        }
        if tunnel_v6_default.is_empty() {
            return;
        }
        let Ok(if6) = fs::read_to_string("/proc/net/if_inet6") else {
            return;
        };
        let has_native_global = if6.lines().any(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            cols.len() >= 6
                && (cols[0].starts_with('2') || cols[0].starts_with('3'))
                && !cols[5].starts_with("amn")
                && !cols[5].starts_with("tun")
        });
        if !has_native_global {
            return;
        }
        if let Ok(ip) = IPV6_PROBE_HOST.parse::<Ipv6Addr>() {
            let target = SocketAddr::V6(SocketAddrV6::new(ip, IPV6_PROBE_PORT, 0, 0));
            if TcpStream::connect_timeout(&target, Duration::from_secs(4)).is_ok() {
                return;
            }
        }
        tunnel_v6_default.sort();
        tunnel_v6_default.dedup();
        println!(
            "ВНИМАНИЕ: IPv6 уходит в туннель ({}) и там не работает ([{IPV6_PROBE_HOST}]:{IPV6_PROBE_PORT} недоступен). При зависании сайтов с AAAA временно отключите IPv6: sudo sysctl -w net.ipv6.conf.all.disable_ipv6=1",
            tunnel_v6_default.join(", ")
        );
    }

    fn read_routing_state(&self) -> Result<RoutingState> {
        if !self.conf_path.exists() {
            return Ok(RoutingState {
                sites: BTreeMap::new(),
                mode: None,
                enabled: None,
            });
        }
        let raw = fs::read_to_string(&self.conf_path)?;
        parse_linux_conf_routing_state(strip_utf8_bom(&raw))
    }

    fn snapshot_raw_settings(&self) -> Result<serde_json::Value> {
        if !self.conf_path.exists() {
            return Ok(serde_json::to_value(RawLinuxConfSnapshot {
                version: 2,
                conf_existed: false,
                except_sites: None,
                route_mode: None,
                split_enabled: None,
            })?);
        }
        let raw = fs::read_to_string(&self.conf_path)?;
        let snap = RawLinuxConfSnapshot {
            version: 2,
            conf_existed: true,
            except_sites: crate::qt::read_qt_ini_value(&raw, "Conf", "ExceptSites"),
            route_mode: crate::qt::read_qt_ini_value(&raw, "Conf", "routeMode"),
            split_enabled: crate::qt::read_qt_ini_value(&raw, "Conf", "sitesSplitTunnelingEnabled"),
        };
        Ok(serde_json::to_value(snap)?)
    }

    fn protected_servers_hash(&self) -> Result<String> {
        if !self.conf_path.exists() {
            return Ok(hash_linux_conf_servers_section(""));
        }
        let raw = fs::read_to_string(&self.conf_path)?;
        Ok(hash_linux_conf_servers_section(&raw))
    }

    fn write_and_verify_routing_state(&self, desired: &RoutingState, pre_hash: &str) -> Result<()> {
        let target_path = resolve_conf_write_path(&self.conf_path);
        let existing = if target_path.exists() {
            fs::read_to_string(&target_path)?
        } else {
            String::new()
        };
        let patched = apply_linux_conf_routing_state(&existing, desired)?;
        atomic_write_private(&target_path, patched.as_bytes())?;

        let read_back = self.read_routing_state()?;
        if &read_back != desired {
            return Err(AppError::Update(
                "AmneziaVPN.conf после записи не совпал с ожидаемым состоянием".to_string(),
            ));
        }
        if self.protected_servers_hash()? != pre_hash {
            return Err(AppError::Update(
                "Запись настроек затронула защищённую секцию [Servers]".to_string(),
            ));
        }
        Ok(())
    }

    fn restore_raw_settings(&self, snapshot: &serde_json::Value, _pre_hash: &str) -> Result<()> {
        let current_srv_hash = self.protected_servers_hash()?;
        let target_path = resolve_conf_write_path(&self.conf_path);
        let existing = if target_path.exists() {
            fs::read_to_string(&target_path)?
        } else {
            String::new()
        };
        let has_other_ini_content = |text: &str| -> bool {
            crate::util::strip_utf8_bom(text).lines().any(|l| {
                let t = l.trim();
                !t.is_empty() && !t.eq_ignore_ascii_case("[Conf]")
            })
        };

        if let Ok(snap) = serde_json::from_value::<RawLinuxConfSnapshot>(snapshot.clone()) {
            if snap.version == 2 {
                let patched = crate::qt::patch_qt_ini_section(
                    &existing,
                    "Conf",
                    &[
                        ("ExceptSites", snap.except_sites.as_deref()),
                        ("routeMode", snap.route_mode.as_deref()),
                        ("sitesSplitTunnelingEnabled", snap.split_enabled.as_deref()),
                    ],
                );
                if !snap.conf_existed && !has_other_ini_content(&patched) {
                    crate::sync::remove_file_if_exists(&target_path)?;
                    return Ok(());
                }
                atomic_write_private(&target_path, patched.as_bytes())?;
                if self.protected_servers_hash()? != current_srv_hash {
                    return Err(AppError::Update(
                        "Rollback AmneziaVPN.conf изменил защищённую секцию [Servers]".to_string(),
                    ));
                }
                return Ok(());
            }
        }

        // Fallback для журналов, где передан сериализованный RoutingState (previous_state) без raw_backup.
        if snapshot.get("sites").is_some() {
            let prev_state: RoutingState = serde_json::from_value(snapshot.clone())?;
            let patched =
                crate::platform::common::restore_linux_conf_routing_state(&existing, &prev_state)?;
            atomic_write_private(&target_path, patched.as_bytes())?;
            if self.protected_servers_hash()? != current_srv_hash {
                return Err(AppError::Update(
                    "Rollback AmneziaVPN.conf изменил защищённую секцию [Servers]".to_string(),
                ));
            }
            return Ok(());
        }

        // Совместимость со старым форматом снимка { present, content }: переносим только 3 ключа [Conf], не затирая [Servers]!
        if let Some(present) = snapshot.get("present").and_then(|v| v.as_bool()) {
            let (ex, rm, en) = if present {
                let content = snapshot
                    .get("content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        AppError::Update("повреждён снимок AmneziaVPN.conf".to_string())
                    })?;
                (
                    crate::qt::read_qt_ini_value(content, "Conf", "ExceptSites"),
                    crate::qt::read_qt_ini_value(content, "Conf", "routeMode"),
                    crate::qt::read_qt_ini_value(content, "Conf", "sitesSplitTunnelingEnabled"),
                )
            } else {
                (None, None, None)
            };
            let patched = crate::qt::patch_qt_ini_section(
                &existing,
                "Conf",
                &[
                    ("ExceptSites", ex.as_deref()),
                    ("routeMode", rm.as_deref()),
                    ("sitesSplitTunnelingEnabled", en.as_deref()),
                ],
            );
            if !present && !has_other_ini_content(&patched) {
                crate::sync::remove_file_if_exists(&target_path)?;
                return Ok(());
            }
            atomic_write_private(&target_path, patched.as_bytes())?;
            if self.protected_servers_hash()? != current_srv_hash {
                return Err(AppError::Update(
                    "Rollback AmneziaVPN.conf изменил защищённую секцию [Servers]".to_string(),
                ));
            }
            return Ok(());
        }

        Err(AppError::Update(
            "Неизвестный формат снимка отката AmneziaVPN.conf".to_string(),
        ))
    }

    fn inspect_session(&self, server_index_override: i32) -> Result<SessionState> {
        let procs = snapshot_linux_processes();
        let gui_running = !is_gui_running(&procs).is_empty();
        let connected = is_linux_tunnel_active(&procs);

        let (auto_connect, conf_server_idx) = if self.conf_path.exists() {
            let raw = fs::read_to_string(&self.conf_path).unwrap_or_default();
            let auto_c = crate::qt::read_qt_ini_value(&raw, "Conf", "autoConnect")
                .is_some_and(|v| v.trim_matches('"').eq_ignore_ascii_case("true"));
            let idx = crate::qt::read_qt_ini_value(&raw, "Servers", "defaultServerIndex")
                .and_then(|v| v.trim_matches('"').parse::<i32>().ok())
                .unwrap_or(0);
            (auto_c, idx)
        } else {
            (false, 0)
        };

        Ok(SessionState {
            gui_running,
            connected,
            auto_connect,
            server_index: if server_index_override >= 0 {
                server_index_override
            } else {
                conf_server_idx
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
                "Указан --no-restart, но AmneziaVPN запущена: закройте её и отключите VPN."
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
        let uid = current_uid();
        let my_pid = std::process::id();
        let procs = snapshot_linux_processes();
        let by_pid: HashMap<u32, &LinuxProc> = procs.iter().map(|p| (p.pid, p)).collect();

        let mut client_pids = HashSet::new();
        let mut desktop_pids = Vec::new();
        for p in &procs {
            if p.uid != uid {
                continue;
            }
            if let Some((_, is_desktop)) = classify_privacy_client(p) {
                if !is_desktop {
                    return Err(AppError::UpdateDeferred(
                        "Обновление отложено: Claude/Codex CLI работает; завершите его вручную."
                            .to_string(),
                    ));
                }
                client_pids.insert(p.pid);
                desktop_pids.push(p.pid);
            }
        }

        // Проверяем, что мы не запущены изнутри защищаемого клиента.
        let mut cursor = my_pid;
        let mut visited = HashSet::new();
        while let Some(row) = by_pid.get(&cursor) {
            if !visited.insert(cursor) {
                break;
            }
            if client_pids.contains(&cursor) {
                return Err(AppError::UpdateDeferred(
                    "Обновление отложено: amnezia-route-sync запущен изнутри Claude/ChatGPT/Codex."
                        .to_string(),
                ));
            }
            if row.ppid == 0 {
                break;
            }
            cursor = row.ppid;
        }

        let tracking_path = state_dir.join(CLIENT_TRACKING_FILENAME);
        let mut tracked: HashMap<u32, TrackedLinuxClient> = if tracking_path.exists() {
            let raw = fs::read_to_string(&tracking_path)?;
            let list: Vec<TrackedLinuxClient> = serde_json::from_str(strip_utf8_bom(&raw))
                .map_err(|_| {
                    AppError::Update(
                        "повреждён список дочерних процессов защищаемых клиентов".to_string(),
                    )
                })?;
            list.into_iter()
                .filter(|t| {
                    t.uid == uid
                        && by_pid
                            .get(&t.pid)
                            .is_some_and(|live| live.uid == uid && live.starttime == t.starttime)
                })
                .map(|t| (t.pid, t))
                .collect()
        } else {
            HashMap::new()
        };

        // Собираем всех потомков до отправки сигнала закрытия.
        let mut tree: HashSet<u32> = client_pids
            .union(&tracked.keys().copied().collect())
            .copied()
            .collect();
        loop {
            let mut added = false;
            for p in &procs {
                if p.uid == uid && tree.contains(&p.ppid) && !tree.contains(&p.pid) {
                    tree.insert(p.pid);
                    tracked.insert(
                        p.pid,
                        TrackedLinuxClient {
                            pid: p.pid,
                            uid,
                            starttime: p.starttime,
                        },
                    );
                    added = true;
                }
            }
            if !added {
                break;
            }
        }

        if !tracked.is_empty() {
            let vec_out: Vec<&TrackedLinuxClient> = tracked.values().collect();
            atomic_write_private(&tracking_path, &json_bytes(&vec_out)?)?;
        }

        for pid in desktop_pids {
            // SAFETY: pid belongs to current uid verified above; SIGTERM requests graceful desktop exit.
            let _ = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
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
                return Err(AppError::UpdateDeferred(
                    "Обновление отложено: защищаемые приложения или их дочерние процессы ещё работают."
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
        let uid = current_uid();
        let procs = snapshot_linux_processes();
        if procs
            .iter()
            .any(|p| p.uid == uid && classify_privacy_client(p).is_some())
        {
            return Err(AppError::SessionChanged(
                "Claude/ChatGPT/Codex запущены во время обновления; операция отменена".to_string(),
            ));
        }
        let tracking_path = state_dir.join(CLIENT_TRACKING_FILENAME);
        if tracking_path.exists() {
            let by_pid: HashMap<u32, &LinuxProc> = procs.iter().map(|p| (p.pid, p)).collect();
            let raw = fs::read_to_string(&tracking_path)?;
            let list: Vec<TrackedLinuxClient> = serde_json::from_str(strip_utf8_bom(&raw))?;
            if list.iter().any(|t| {
                t.uid == uid
                    && by_pid
                        .get(&t.pid)
                        .is_some_and(|live| live.uid == uid && live.starttime == t.starttime)
            }) {
                return Err(AppError::SessionChanged(
                    "Дочерние процессы Claude/ChatGPT/Codex ещё работают".to_string(),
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
        let procs = snapshot_linux_processes();
        if !is_gui_running(&procs).is_empty() || is_linux_tunnel_active(&procs) {
            return Err(AppError::SessionChanged(
                "AmneziaVPN запущена или подключена во время записи; работающее приложение не отключается"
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
                "Обновление отложено: остановка AmneziaVPN требует разового --allow-vpn-reconnect."
                    .to_string(),
            ));
        }
        self.assert_privacy_clients_stopped(state_dir, keep_clients_open, allow_reconnect)?;
        if session.connected {
            let _ = query_daemon_socket(r#"{"type":"deactivate"}"#);
        }
        let procs = snapshot_linux_processes();
        for pid in is_gui_running(&procs) {
            // SAFETY: pid belongs to current user's AmneziaVPN GUI.
            let _ = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            let p = snapshot_linux_processes();
            if is_gui_running(&p).is_empty() && !is_linux_tunnel_active(&p) {
                thread::sleep(Duration::from_millis(500));
                return Ok(());
            }
            thread::sleep(Duration::from_millis(250));
        }
        Err(AppError::Update(
            "AmneziaVPN или туннель не завершились за 20 секунд; настройки не изменены".to_string(),
        ))
    }

    fn restore_amnezia(&self, session: &SessionState) -> Result<()> {
        if !session.gui_running && !session.connected {
            return Ok(());
        }
        let Some(bin) = find_amnezia_binary() else {
            return Err(AppError::Update(
                "Не найден бинарник AmneziaVPN для перезапуска сессии".to_string(),
            ));
        };
        let mut cmd = Command::new(&bin);
        if session.connected && !session.auto_connect {
            cmd.args(["--connect", &session.server_index.to_string()]);
        } else if session.connected {
            cmd.arg("--autostart");
        }
        cmd.spawn()
            .map_err(|e| AppError::Update(format!("Не удалось запустить AmneziaVPN: {e}")))?;

        let gui_deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < gui_deadline {
            let p = snapshot_linux_processes();
            if !is_gui_running(&p).is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        if session.gui_running && is_gui_running(&snapshot_linux_processes()).is_empty() {
            return Err(AppError::Update(
                "Настройки записаны, но процесс AmneziaVPN не появился за 20 секунд".to_string(),
            ));
        }
        if session.connected {
            let tun_deadline = Instant::now() + Duration::from_secs(45);
            while Instant::now() < tun_deadline {
                let p = snapshot_linux_processes();
                if is_linux_tunnel_active(&p) {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(500));
            }
            return Err(AppError::Update(
                "Туннель AmneziaVPN не поднялся за 45 секунд после обновления".to_string(),
            ));
        }
        Ok(())
    }

    fn notify_deferred(&self, import_path: &Path) {
        let _ = Command::new("notify-send")
            .args([
                "Amnezia RU Direct",
                &format!(
                    "VPN включён, список отложен. Для применения на лету импортируйте {}",
                    import_path.display()
                ),
            ])
            .output();
    }
}

pub fn run_install(sync_opts: &SyncOptions) -> Result<()> {
    let backend = LinuxBackend::new();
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
        .ok_or_else(|| AppError::Update("Не задан HOME текущего пользователя".to_string()))?;

    let bin_dir = home.join(".local").join("bin");
    let target_bin = bin_dir.join("amnezia-route-sync");
    let systemd_dir = valid_xdg_dir("XDG_CONFIG_HOME")
        .unwrap_or_else(|| home.join(".config"))
        .join("systemd")
        .join("user");
    let service_path = systemd_dir.join("amnezia-route-sync.service");
    let timer_path = systemd_dir.join("amnezia-route-sync.timer");

    if let Some(ref custom_state) = normalized_opts.state_dir.clone() {
        fs::create_dir_all(custom_state)?;
        let abs = custom_state.canonicalize()?;
        if abs.to_string_lossy().contains(['\r', '\n']) {
            return Err(AppError::Update(
                "Путь --state-dir не должен содержать переносы строк.".to_string(),
            ));
        }
        normalized_opts.state_dir = Some(abs);
    }
    if target_bin.to_string_lossy().contains(['\r', '\n']) {
        return Err(AppError::Update(
            "Путь установки не должен содержать переносы строк.".to_string(),
        ));
    }

    let mut dry_opts = normalized_opts.clone();
    dry_opts.dry_run = true;
    dry_opts.allow_vpn_reconnect = false;
    dry_opts.keep_clients_open = false;
    run_sync(&backend, &dry_opts)?;
    if normalized_opts.dry_run {
        return Ok(());
    }

    let default_state = backend.default_state_dir();
    let effective_state = normalized_opts
        .state_dir
        .clone()
        .unwrap_or_else(|| default_state.clone());
    crate::sync::import_repo_protected_ips_if_present(
        normalized_opts.source.as_deref(),
        &effective_state,
    )?;
    if effective_state != default_state {
        let meta = serde_json::json!({
            "version": 1,
            "state_dir": effective_state.to_string_lossy(),
        });
        crate::util::atomic_write_private(
            &default_state.join("install-meta.json"),
            &crate::util::json_bytes(&meta)?,
        )?;
    } else {
        let _ = crate::sync::remove_file_if_exists(&default_state.join("install-meta.json"));
    }

    let current_exe = std::env::current_exe()?;
    if current_exe != target_bin {
        let bytes = fs::read(&current_exe)?;
        atomic_write_executable(&target_bin, &bytes)?;
    }

    let mut extra_args = Vec::new();
    extra_args.push(
        if normalized_opts.lite {
            "--lite"
        } else {
            "--full"
        }
        .to_string(),
    );
    if normalized_opts.replace_all {
        extra_args.push("--replace-all".to_string());
    }
    if normalized_opts.with_domains {
        extra_args.push("--with-domains".to_string());
    }
    if let Some(ref src) = normalized_opts.source {
        extra_args.push("--source".to_string());
        extra_args.push(src.clone());
    }
    if let Some(ref st_dir) = normalized_opts.state_dir {
        extra_args.push("--state-dir".to_string());
        extra_args.push(st_dir.to_string_lossy().into_owned());
    }

    atomic_write(
        &service_path,
        render_linux_systemd_service(&target_bin.to_string_lossy(), &extra_args).as_bytes(),
    )?;
    atomic_write(&timer_path, render_linux_systemd_timer().as_bytes())?;

    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output();
    let timer_out = Command::new("systemctl")
        .args(["--user", "enable", "--now", "amnezia-route-sync.timer"])
        .output();
    if timer_out.map(|o| !o.status.success()).unwrap_or(true) {
        eprintln!(
            "ПРЕДУПРЕЖДЕНИЕ: systemctl --user не активировал таймер (возможно, сессия без systemd user bus); unit-файлы записаны в {}",
            systemd_dir.display()
        );
    }

    run_sync(&backend, &normalized_opts)?;

    println!("Установлено: {}", target_bin.display());
    println!("Таймер systemd: {}", timer_path.display());
    println!("Обновление: раз в неделю, воскресенье 12:00 по местному времени");
    println!("Статус: amnezia-route-sync status");
    Ok(())
}

pub fn run_uninstall() -> Result<()> {
    let backend = LinuxBackend::new();
    let state_dir = backend.default_state_dir();
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| AppError::Update("Не задан HOME текущего пользователя".to_string()))?;

    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "amnezia-route-sync.timer"])
        .output();
    let _ = Command::new("systemctl")
        .args(["--user", "stop", "amnezia-route-sync.service"])
        .output();

    let custom_state_dir = fs::read_to_string(state_dir.join("install-meta.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(strip_utf8_bom(&s)).ok())
        .and_then(|v| {
            v.get("state_dir")
                .and_then(|d| d.as_str())
                .map(PathBuf::from)
        });
    for dir_to_recover in [Some(state_dir.clone()), custom_state_dir]
        .into_iter()
        .flatten()
    {
        let journal_path = dir_to_recover.join(backend.journal_filename());
        if journal_path.exists() {
            let rec_opts = SyncOptions {
                recover_only: true,
                state_dir: Some(dir_to_recover.clone()),
                ..Default::default()
            };
            run_sync(&backend, &rec_opts)?;
        }
        if journal_path.exists() {
            return Err(AppError::Update(
                "Routing recovery не завершён; файлы сохранены.".to_string(),
            ));
        }
    }

    let systemd_dir = valid_xdg_dir("XDG_CONFIG_HOME")
        .unwrap_or_else(|| home.join(".config"))
        .join("systemd")
        .join("user");
    let _ = fs::remove_file(systemd_dir.join("amnezia-route-sync.timer"));
    let _ = fs::remove_file(systemd_dir.join("amnezia-route-sync.service"));
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output();

    if state_dir.exists() {
        fs::remove_dir_all(&state_dir)?;
    }
    let target_bin = home.join(".local").join("bin").join("amnezia-route-sync");
    let _ = fs::remove_file(&target_bin);

    println!("Автообновление удалено. Список RU Direct в AmneziaVPN сохранён.");
    Ok(())
}

pub fn run_status(state_dir_override: Option<&Path>) -> Result<()> {
    let backend = LinuxBackend::new();
    backend.warn_broken_ipv6();
    let state_dir = state_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| backend.default_state_dir());
    let routing = backend.read_routing_state()?;
    let managed = load_string_list(&state_dir.join(backend.managed_filename())).unwrap_or_default();
    let manual_count = crate::sync::count_manual_entries(&routing.sites, &managed);
    let session = backend.inspect_session(-1)?;

    println!("Конфиг AmneziaVPN: {}", backend.conf_path.display());
    println!("Записей в Conf/ExceptSites: {}", routing.sites.len());
    println!("routeMode: {:?} (нужно Some(2))", routing.mode);
    println!(
        "sitesSplitTunnelingEnabled: {:?} (нужно Some(true))",
        routing.enabled
    );
    println!(
        "Записей под управлением amnezia-route-sync: {}",
        managed.len()
    );
    println!("Ручных записей пользователя (сохраняются всегда, включая --lite): {manual_count}");
    println!(
        "GUI запущена: {}; VPN-туннель активен: {}",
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
