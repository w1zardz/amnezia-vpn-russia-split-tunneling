use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::catalog::is_strict_ascii_hostname;
use crate::error::{AppError, Result};
use crate::ipv4::{
    Ipv4Cidr, MAX_ADDRESSES, MIN_PREFIXLEN, PRIVATE_SUBNET_RANGES, carve_protected_ips,
    collapse_cidrs, collapse_cidrs_bounded, is_global_ipv4, parse_canonical_ipv4,
};
use crate::qt::assert_qt_codec;
use crate::util::{atomic_write_private, http_get, json_bytes, strip_utf8_bom};

pub const LIST_BASE: &str =
    "https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/master/dist";
pub const LIST_FULL_DOMAINS: &str = "https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/master/dist/amnezia-ru-direct.json";
pub const LIST_FULL_IP: &str = "https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/master/dist/amnezia-ru-direct-ip.json";
pub const LIST_LITE: &str = "https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/master/dist/amnezia-ru-direct-lite.json";

pub const ROUTE_MODE_VPN_ALL_EXCEPT_SITES: i32 = 2;
pub const MAX_LIST_BYTES: usize = 4_194_304;
pub const MIN_ROUTES: usize = 40;
pub const MAX_ROUTES: usize = 1_500;
pub const MAX_EFFECTIVE_ROUTES_CLIENT: usize = 2_000;
pub const MIN_ENTRIES: usize = 300;
pub const MAX_ENTRIES: usize = 4_000;
pub const MAX_REGISTRY_ENTRIES: usize = 4_096;

pub const YOUTUBE_INGEST_DOMAINS: [&str; 2] = ["a.rtmps.youtube.com", "b.rtmps.youtube.com"];

pub const IPV6_PROBE_HOST: &str = "2a02:6b8::347";
pub const IPV6_PROBE_PORT: u16 = 443;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingState {
    pub sites: BTreeMap<String, Vec<String>>,
    pub mode: Option<i32>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    pub gui_running: bool,
    pub connected: bool,
    pub auto_connect: bool,
    pub server_index: i32,
}

#[derive(Debug, Clone)]
pub struct ParsedImportList {
    pub raw_text: String,
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
    pub domain_addresses: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsCacheDoc {
    pub version: u32,
    pub updated_at: String,
    pub domains: Vec<String>,
    pub addresses: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub last_known_addresses: BTreeMap<String, Vec<String>>,
    #[serde(default = "default_true")]
    pub complete: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct DnsResolution {
    pub addresses: BTreeMap<String, Vec<String>>,
    pub previous_addresses: BTreeMap<String, Vec<String>>,
    pub updated_at: String,
    pub cached: bool,
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct ManagedRoutePlan {
    pub entries: Vec<String>,
    pub domain_addresses: BTreeMap<String, Vec<String>>,
    pub input_route_count: usize,
    pub removed_route_count: usize,
    pub unresolved_domain_count: usize,
}

#[derive(Debug, Clone)]
pub struct SyncOptions {
    pub dry_run: bool,
    pub lite: bool,
    pub source: Option<String>,
    pub replace_all: bool,
    pub no_restart: bool,
    pub allow_vpn_reconnect: bool,
    pub keep_clients_open: bool,
    pub no_local_subnets: bool,
    pub with_domains: bool,
    pub youtube_ingest_direct: bool,
    pub server_index: i32,
    pub dns_cache_hours: u32,
    pub state_dir: Option<PathBuf>,
    pub prepared_plan: Option<PathBuf>,
    pub recover_only: bool,
    pub apply_deferred: bool,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            lite: false,
            source: None,
            replace_all: false,
            no_restart: false,
            allow_vpn_reconnect: false,
            keep_clients_open: false,
            no_local_subnets: false,
            with_domains: false,
            youtube_ingest_direct: false,
            server_index: -1,
            dns_cache_hours: 6,
            state_dir: None,
            prepared_plan: None,
            recover_only: false,
            apply_deferred: false,
        }
    }
}

pub trait PlatformBackend {
    fn platform_name(&self) -> &'static str;
    fn default_list_url(&self, lite: bool) -> &'static str;
    fn uses_domain_compaction(&self) -> bool;
    fn default_local_subnets(&self) -> bool;
    fn default_state_dir(&self) -> PathBuf;
    fn managed_filename(&self) -> &'static str;
    fn journal_filename(&self) -> &'static str;

    fn acquire_lock(&self, state_dir: &Path) -> Result<Option<Box<dyn std::any::Any>>>;
    fn verify_app_installed(&self) -> Result<String>;
    fn warn_broken_ipv6(&self);

    fn read_routing_state(&self) -> Result<RoutingState>;
    fn snapshot_raw_settings(&self) -> Result<serde_json::Value>;
    fn protected_servers_hash(&self) -> Result<String>;
    fn write_and_verify_routing_state(&self, desired: &RoutingState, pre_hash: &str) -> Result<()>;
    fn restore_raw_settings(&self, snapshot: &serde_json::Value, pre_hash: &str) -> Result<()>;

    fn inspect_session(&self, server_index_override: i32) -> Result<SessionState>;
    fn validate_session_for_mutation(&self, session: &SessionState, no_restart: bool)
    -> Result<()>;

    fn close_privacy_clients(
        &self,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()>;
    fn assert_privacy_clients_stopped(
        &self,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()>;
    fn assert_amnezia_stopped(
        &self,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()>;
    fn stop_amnezia(
        &self,
        session: &SessionState,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()>;
    fn restore_amnezia(&self, session: &SessionState) -> Result<()>;
    fn notify_deferred(&self, import_path: &Path);
}

pub fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AppError::Update(format!(
            "не удалось удалить {}: {err}",
            path.display()
        ))),
    }
}

pub fn count_manual_entries(sites: &BTreeMap<String, Vec<String>>, managed: &[String]) -> usize {
    let managed_set: HashSet<&str> = managed.iter().map(String::as_str).collect();
    sites
        .keys()
        .filter(|k| !managed_set.contains(k.as_str()))
        .count()
}

pub fn import_repo_protected_ips_if_present(source: Option<&str>, state_dir: &Path) -> Result<()> {
    let dest = state_dir.join("protected-ips.json");
    if dest.exists() {
        let _ = load_protected_ips(&dest)?;
        return Ok(());
    }
    let mut candidates = Vec::new();
    if let Some(src) = source {
        if !src.to_ascii_lowercase().starts_with("https://") {
            let p = Path::new(src);
            for anc in p.ancestors().take(4) {
                let c = anc.join("config").join("protected-ips.json");
                if c.is_file() {
                    candidates.push(c);
                    break;
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let c = cwd.join("config").join("protected-ips.json");
        if c.is_file() && !candidates.contains(&c) {
            candidates.push(c);
        }
    }
    if let Some(found) = candidates.into_iter().next() {
        let parsed = load_protected_ips(&found)?;
        if !parsed.is_empty() {
            let raw = fs::read(&found)?;
            atomic_write_private(&dest, &raw)?;
            println!(
                "Импортирована локальная защита IP VPN-сервера: {} ({} IP)",
                dest.display(),
                parsed.len()
            );
        }
    }
    Ok(())
}

fn validate_sites_against_protected_ips(
    sites: &BTreeMap<String, Vec<String>>,
    protected_ips: &BTreeSet<Ipv4Addr>,
) -> Result<()> {
    if protected_ips.is_empty() {
        return Ok(());
    }
    for (key, vals) in sites {
        if PRIVATE_SUBNET_RANGES.contains(&key.as_str()) {
            let net = Ipv4Cidr::parse_strict(key)?;
            for &prot in protected_ips {
                if net.contains_addr(prot) {
                    return Err(AppError::Update(format!(
                        "защищённый IP {prot} попадает в локальную подсеть {key}; добавьте --no-local-subnets"
                    )));
                }
            }
            continue;
        }
        if let Ok(net) = Ipv4Cidr::parse_strict(key) {
            for &prot in protected_ips {
                if net.contains_addr(prot) {
                    return Err(AppError::Update(format!(
                        "маршрут или ручная запись {key} покрывает защищённый IP {prot}"
                    )));
                }
            }
        }
        for raw_ip in vals {
            if let Ok(ip) = parse_canonical_ipv4(raw_ip.trim()) {
                if protected_ips.contains(&ip) {
                    return Err(AppError::Update(format!(
                        "запись {key} содержит защищённый IP {ip}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn fingerprint_protected_ips(protected_ips: &BTreeSet<Ipv4Addr>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for ip in protected_ips {
        h.update(ip.octets());
    }
    format!("{:x}", h.finalize())
}

pub fn load_protected_ips(path: &Path) -> Result<BTreeSet<Ipv4Addr>> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => {
            return Err(AppError::Update(format!(
                "не удалось прочитать {}: {e}",
                path.display()
            )));
        }
    };
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))
        .map_err(|e| AppError::Update(format!("не удалось прочитать {}: {e}", path.display())))?;
    let arr = if let Some(obj) = doc.as_object() {
        obj.get("protected_ips").and_then(|v| v.as_array())
    } else {
        doc.as_array()
    };
    let Some(values) = arr else {
        return Err(AppError::Update(format!(
            "{}: ожидается список protected_ips",
            path.display()
        )));
    };
    let mut out = BTreeSet::new();
    for item in values {
        let Some(s) = item.as_str() else {
            return Err(AppError::Update(format!(
                "{}: неверный IP в protected_ips",
                path.display()
            )));
        };
        if s.contains(':') {
            return Err(AppError::Update(format!(
                "{}: protected_ips поддерживает только IPv4",
                path.display()
            )));
        }
        let ip = parse_canonical_ipv4(s).map_err(|_| {
            AppError::Update(format!("{}: неверный IP в protected_ips", path.display()))
        })?;
        out.insert(ip);
    }
    Ok(out)
}

pub fn filter_public_ipv4_strings(values: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ip) = parse_canonical_ipv4(trimmed) {
            if is_global_ipv4(ip) {
                set.insert(ip);
            }
        }
    }
    set.into_iter().map(|ip| ip.to_string()).collect()
}

pub fn fetch_source_text(source: &str) -> Result<String> {
    if source.starts_with("https://") {
        let bytes =
            http_get(source, MAX_LIST_BYTES, 45).map_err(|e| AppError::Update(e.to_string()))?;
        if bytes.is_empty() {
            return Err(AppError::Update(format!("Источник пуст: {source}")));
        }
        let text = String::from_utf8(bytes)
            .map_err(|e| AppError::Update(format!("Источник не в UTF-8 ({source}): {e}")))?;
        return Ok(strip_utf8_bom(&text).to_string());
    }
    if source.contains("://") {
        return Err(AppError::Update(format!("Разрешён только HTTPS: {source}")));
    }
    let path = Path::new(source);
    let meta = fs::metadata(path)
        .map_err(|_| AppError::Update(format!("Не найден файл списка: {source}")))?;
    if !meta.is_file() {
        return Err(AppError::Update(format!("Не найден файл списка: {source}")));
    }
    if meta.len() > MAX_LIST_BYTES as u64 {
        return Err(AppError::Update(format!(
            "Файл списка больше {MAX_LIST_BYTES} байт: {source}"
        )));
    }
    let bytes = fs::read(path)
        .map_err(|e| AppError::Update(format!("не удалось прочитать {source}: {e}")))?;
    let text = String::from_utf8(bytes)
        .map_err(|e| AppError::Update(format!("файл списка не в UTF-8 ({source}): {e}")))?;
    Ok(strip_utf8_bom(&text).to_string())
}

pub fn parse_import_list(
    text: &str,
    source_name: &str,
    protected_ips: &BTreeSet<Ipv4Addr>,
) -> Result<ParsedImportList> {
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(text)).map_err(|_| {
        AppError::Update(format!("{source_name}: список не является валидным JSON"))
    })?;
    let Some(entries) = doc.as_array() else {
        return Err(AppError::Update(format!(
            "{source_name}: ожидается непустой массив записей"
        )));
    };
    if entries.is_empty() {
        return Err(AppError::Update(format!(
            "{source_name}: ожидается непустой массив записей"
        )));
    }

    let mut domains = BTreeSet::new();
    let mut networks = Vec::new();
    let mut snapshot_addresses: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen = HashSet::new();

    for (idx, entry_val) in entries.iter().enumerate() {
        let Some(entry) = entry_val.as_object() else {
            return Err(AppError::Update(format!(
                "{source_name}: запись {idx} не является объектом"
            )));
        };
        let Some(raw_host) = entry
            .get("hostname")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(AppError::Update(format!(
                "{source_name}: запись {idx} без hostname"
            )));
        };
        let value = raw_host.to_ascii_lowercase();
        let value = value.trim_end_matches('.').to_string();
        if !seen.insert(value.clone()) {
            continue;
        }

        if value.contains('/') || value.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            let cidr = Ipv4Cidr::parse_strict(&value).map_err(|_| {
                AppError::Update(format!("{source_name}: некорректная сеть {value:?}"))
            })?;
            if cidr.prefix < MIN_PREFIXLEN {
                return Err(AppError::Update(format!(
                    "{source_name}: слишком широкая сеть {value}"
                )));
            }
            if !cidr.is_global() {
                return Err(AppError::Update(format!(
                    "{source_name}: сеть {value} не является публичной"
                )));
            }
            networks.push(cidr);
            continue;
        }

        if !is_strict_ascii_hostname(&value) {
            return Err(AppError::Update(format!(
                "{source_name}: некорректный домен {value:?}"
            )));
        }
        domains.insert(value.clone());

        let mut raw_ips = Vec::new();
        if let Some(ips_arr) = entry.get("ips").and_then(|v| v.as_array()) {
            for item in ips_arr {
                if let Some(s) = item.as_str() {
                    raw_ips.push(s.to_string());
                }
            }
        }
        if let Some(single) = entry.get("ip").and_then(|v| v.as_str()) {
            raw_ips.push(single.to_string());
        }
        let public_ips: Vec<String> = filter_public_ipv4_strings(&raw_ips)
            .into_iter()
            .filter(|s| {
                parse_canonical_ipv4(s)
                    .map(|ip| !protected_ips.contains(&ip))
                    .unwrap_or(false)
            })
            .collect();
        if !public_ips.is_empty() {
            snapshot_addresses.insert(value, public_ips);
        }
    }

    let total = domains.len() + networks.len();
    if !(MIN_ENTRIES..=MAX_ENTRIES).contains(&total) {
        return Err(AppError::Update(format!(
            "{source_name}: {total} записей вне допустимого диапазона {MIN_ENTRIES}..{MAX_ENTRIES}"
        )));
    }

    let carved = carve_protected_ips(networks, protected_ips);
    let collapsed = collapse_cidrs_bounded(carved, MIN_PREFIXLEN);
    if !(MIN_ROUTES..=MAX_ROUTES).contains(&collapsed.len()) {
        return Err(AppError::Update(format!(
            "подозрительное число маршрутов: {} (допустимо {MIN_ROUTES}..{MAX_ROUTES})",
            collapsed.len()
        )));
    }
    let covered: u64 = collapsed.iter().map(|c| c.num_addresses()).sum();
    if covered > MAX_ADDRESSES {
        return Err(AppError::Update(format!(
            "список покрывает слишком много IPv4-адресов: {covered}"
        )));
    }
    for net in &collapsed {
        if protected_ips.iter().any(|&ip| net.contains_addr(ip)) {
            return Err(AppError::Update(
                "итоговый маршрут покрывает protected IP".to_string(),
            ));
        }
    }

    Ok(ParsedImportList {
        raw_text: text.to_string(),
        domains: domains.into_iter().collect(),
        cidrs: collapsed.into_iter().map(|c| c.to_string()).collect(),
        domain_addresses: snapshot_addresses,
    })
}

pub fn resolve_client_domains(
    domains: &[String],
    cache_path: &Path,
    dns_cache_hours: u32,
    timeout_secs: u64,
    concurrency: usize,
) -> DnsResolution {
    let now_str = Utc::now().to_rfc3339();
    let mut previous_addresses: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Ok(raw) = fs::read_to_string(cache_path) {
        if let Ok(cached) = serde_json::from_str::<DnsCacheDoc>(strip_utf8_bom(&raw)) {
            if cached.version == 1 {
                for (host, ips) in &cached.addresses {
                    let clean = filter_public_ipv4_strings(ips);
                    if !clean.is_empty() {
                        previous_addresses.insert(host.clone(), clean);
                    }
                }
                for (host, ips) in &cached.last_known_addresses {
                    let clean = filter_public_ipv4_strings(ips);
                    if !clean.is_empty() {
                        previous_addresses.insert(host.clone(), clean);
                    }
                }

                if domains.is_empty() {
                    return DnsResolution {
                        addresses: BTreeMap::new(),
                        previous_addresses,
                        updated_at: now_str,
                        cached: false,
                        complete: true,
                    };
                }

                if dns_cache_hours > 0 && cached.complete {
                    if let Ok(updated_dt) = DateTime::parse_from_rfc3339(&cached.updated_at) {
                        let age = Utc::now().signed_duration_since(updated_dt.with_timezone(&Utc));
                        // За 5 минут до истечения срока уже обновляем кэш
                        let max_minutes = (dns_cache_hours as i64) * 60 - 5;
                        if age.num_seconds() >= 0 && age.num_minutes() < max_minutes {
                            let cached_domains: BTreeSet<&String> = cached.domains.iter().collect();
                            if domains.iter().all(|d| cached_domains.contains(d)) {
                                let wanted: BTreeSet<&str> =
                                    domains.iter().map(String::as_str).collect();
                                let mut fresh = BTreeMap::new();
                                for (k, v) in &cached.addresses {
                                    if !wanted.contains(k.as_str()) {
                                        continue;
                                    }
                                    let clean = filter_public_ipv4_strings(v);
                                    if !clean.is_empty() {
                                        fresh.insert(k.clone(), clean);
                                    }
                                }
                                if !fresh.is_empty() {
                                    return DnsResolution {
                                        addresses: fresh,
                                        previous_addresses,
                                        updated_at: cached.updated_at,
                                        cached: true,
                                        complete: true,
                                    };
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if domains.is_empty() {
        return DnsResolution {
            addresses: BTreeMap::new(),
            previous_addresses,
            updated_at: now_str,
            cached: false,
            complete: true,
        };
    }

    struct DnsPoolState {
        inner: Mutex<(BTreeMap<String, Vec<String>>, usize)>,
        done_cv: Condvar,
        next_idx: AtomicUsize,
        domains: Arc<[String]>,
        deadline: Instant,
    }

    struct WorkerFinishGuard<'a>(&'a DnsPoolState);
    impl Drop for WorkerFinishGuard<'_> {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.0.inner.lock() {
                guard.1 = guard.1.saturating_sub(1);
                if guard.1 == 0 {
                    self.0.done_cv.notify_all();
                }
            }
        }
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let workers = concurrency.max(1).min(domains.len().max(1));
    let pool = Arc::new(DnsPoolState {
        inner: Mutex::new((BTreeMap::new(), workers)),
        done_cv: Condvar::new(),
        next_idx: AtomicUsize::new(0),
        domains: Arc::from(domains),
        deadline,
    });

    for _ in 0..workers {
        let pool_ref = Arc::clone(&pool);
        thread::spawn(move || {
            let _finish = WorkerFinishGuard(&pool_ref);
            loop {
                if Instant::now() >= pool_ref.deadline {
                    break;
                }
                let idx = pool_ref.next_idx.fetch_add(1, Ordering::Relaxed);
                let Some(domain) = pool_ref.domains.get(idx) else {
                    break;
                };
                if let Ok(addrs) = (domain.as_str(), 443u16).to_socket_addrs() {
                    let mut ips = BTreeSet::new();
                    for sock in addrs {
                        if let IpAddr::V4(v4) = sock.ip() {
                            if is_global_ipv4(v4) {
                                ips.insert(v4);
                            }
                        }
                    }
                    if !ips.is_empty() && Instant::now() < pool_ref.deadline {
                        let list: Vec<String> = ips.into_iter().map(|i| i.to_string()).collect();
                        if let Ok(mut guard) = pool_ref.inner.lock() {
                            guard.0.insert(domain.clone(), list);
                        }
                    }
                }
            }
        });
    }

    let mut timed_out = false;
    let addresses = if let Ok(mut guard) = pool.inner.lock() {
        while guard.1 > 0 {
            let now = Instant::now();
            if now >= deadline {
                timed_out = true;
                break;
            }
            match pool.done_cv.wait_timeout(guard, deadline - now) {
                Ok((g, res)) => {
                    guard = g;
                    if res.timed_out() {
                        timed_out = true;
                        break;
                    }
                }
                Err(poisoned) => {
                    guard = poisoned.into_inner().0;
                    timed_out = true;
                    break;
                }
            }
        }
        guard.0.clone()
    } else {
        timed_out = true;
        BTreeMap::new()
    };
    let all_visited = pool.next_idx.load(Ordering::Relaxed) >= domains.len();
    let complete = !timed_out && all_visited && (!addresses.is_empty() || domains.is_empty());
    let failed = domains.len().saturating_sub(addresses.len());
    if failed > 0 {
        eprintln!(
            "ПРЕДУПРЕЖДЕНИЕ: DNS: для {failed} из {} доменов нет свежего публичного IPv4; сохранены прежние IP, если они были.",
            domains.len()
        );
    }

    DnsResolution {
        addresses,
        previous_addresses,
        updated_at: Utc::now().to_rfc3339(),
        cached: false,
        complete,
    }
}

pub fn compute_compacted_route_plan(
    list: &ParsedImportList,
    dns: &DnsResolution,
    current_sites: &BTreeMap<String, Vec<String>>,
    previous_managed: &[String],
    youtube_ingest_direct: bool,
    protected_ips: &BTreeSet<Ipv4Addr>,
) -> Result<ManagedRoutePlan> {
    let mut networks = Vec::with_capacity(list.cidrs.len() + list.domains.len() * 2);
    for cidr_str in &list.cidrs {
        networks.push(Ipv4Cidr::parse_strict(cidr_str)?);
    }
    let owned: HashSet<&str> = previous_managed.iter().map(String::as_str).collect();
    let mut domain_addresses: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unresolved = 0usize;

    for domain in &list.domains {
        let is_yt = youtube_ingest_direct && YOUTUBE_INGEST_DOMAINS.contains(&domain.as_str());
        let mut sources: Vec<Option<&Vec<String>>> = Vec::with_capacity(4);
        if is_yt {
            sources.push(dns.addresses.get(domain));
            sources.push(dns.previous_addresses.get(domain));
            if owned.contains(domain.as_str()) {
                sources.push(current_sites.get(domain));
            }
            sources.push(list.domain_addresses.get(domain));
        } else {
            sources.push(list.domain_addresses.get(domain));
            sources.push(dns.addresses.get(domain));
            sources.push(dns.previous_addresses.get(domain));
            if owned.contains(domain.as_str()) {
                sources.push(current_sites.get(domain));
            }
        }

        let mut chosen_ips = Vec::new();
        for src_opt in sources.into_iter().flatten() {
            let clean: Vec<String> = filter_public_ipv4_strings(src_opt)
                .into_iter()
                .filter(|s| {
                    parse_canonical_ipv4(s)
                        .map(|ip| !protected_ips.contains(&ip))
                        .unwrap_or(false)
                })
                .collect();
            if !clean.is_empty() {
                chosen_ips = clean;
                break;
            }
        }

        if is_yt {
            if chosen_ips.is_empty() {
                return Err(AppError::Update(format!(
                    "YouTube ingest: нет известных публичных IPv4 для {domain}; настройки не изменены."
                )));
            }
            if chosen_ips.len() > 32 {
                return Err(AppError::Update(format!(
                    "YouTube ingest: слишком много IPv4 для {domain}; настройки не изменены."
                )));
            }
            if !dns.addresses.contains_key(domain) {
                eprintln!(
                    "ПРЕДУПРЕЖДЕНИЕ: YouTube ingest: DNS {domain} недоступен, использую последние известные IPv4."
                );
            }
        }

        if chosen_ips.is_empty() {
            unresolved += 1;
            continue;
        }
        for ip in &chosen_ips {
            networks.push(Ipv4Cidr::parse_strict(ip)?);
        }
        domain_addresses.insert(domain.clone(), chosen_ips);
    }

    let input_route_count = networks.len();
    let carved = carve_protected_ips(networks, protected_ips);
    let collapsed = collapse_cidrs_bounded(carved, MIN_PREFIXLEN);
    if collapsed.len() > MAX_EFFECTIVE_ROUTES_CLIENT {
        return Err(AppError::Update(format!(
            "После DNS осталось {} маршрутов (лимит {MAX_EFFECTIVE_ROUTES_CLIENT}). Используйте --lite; настройки не изменены.",
            collapsed.len()
        )));
    }
    let covered: u64 = collapsed.iter().map(|c| c.num_addresses()).sum();
    if covered > MAX_ADDRESSES {
        return Err(AppError::Update(format!(
            "DNS-список покрывает слишком много IPv4: {covered}"
        )));
    }
    for net in &collapsed {
        if protected_ips.iter().any(|&ip| net.contains_addr(ip)) {
            return Err(AppError::Update(
                "итоговый маршрут после DNS покрывает protected IP".to_string(),
            ));
        }
    }

    let removed = input_route_count.saturating_sub(collapsed.len());
    Ok(ManagedRoutePlan {
        entries: collapsed.into_iter().map(|c| c.to_string()).collect(),
        domain_addresses,
        input_route_count,
        removed_route_count: removed,
        unresolved_domain_count: unresolved,
    })
}

pub fn compute_owned_entries(
    current: &BTreeMap<String, Vec<String>>,
    previous_managed: &[String],
    entries: &[String],
    replace_all: bool,
) -> Vec<String> {
    let prev_set: HashSet<&str> = previous_managed.iter().map(String::as_str).collect();
    entries
        .iter()
        .filter(|entry| {
            replace_all
                || prev_set.contains(entry.as_str())
                || !current.contains_key(entry.as_str())
        })
        .cloned()
        .collect()
}

pub fn merge_desired_sites(
    current: &BTreeMap<String, Vec<String>>,
    previous_managed: &[String],
    entries: &[String],
    domain_addresses: &BTreeMap<String, Vec<String>>,
    replace_all: bool,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut desired: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if !replace_all {
        let prev_set: HashSet<&str> = previous_managed.iter().map(String::as_str).collect();
        for (k, v) in current {
            if !prev_set.contains(k.as_str()) {
                desired.insert(k.clone(), v.clone());
            }
        }
    }

    for entry in entries {
        if desired.contains_key(entry) {
            // Ручная запись пользователя сохраняет свои значения и статус владения.
            continue;
        }
        if let Some(ips) = domain_addresses.get(entry) {
            desired.insert(entry.clone(), ips.clone());
        } else if is_strict_ascii_hostname(entry) && current.contains_key(entry) {
            desired.insert(entry.clone(), filter_public_ipv4_strings(&current[entry]));
        } else if current.contains_key(entry) && !entry.contains('/') {
            desired.insert(entry.clone(), current[entry].clone());
        } else {
            desired.insert(entry.clone(), Vec::new());
        }
    }

    if desired.len() > MAX_REGISTRY_ENTRIES {
        return Err(AppError::Update(format!(
            "итоговый список из {} записей превышает лимит {MAX_REGISTRY_ENTRIES}",
            desired.len()
        )));
    }
    Ok(desired)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PreparedPlanDoc {
    version: u32,
    created_at: String,
    source: String,
    lite: bool,
    no_local_subnets: bool,
    youtube_ingest_direct: bool,
    dns_cache_hours: u32,
    #[serde(default)]
    protected_fingerprint: String,
    #[serde(default)]
    requested_domains: Vec<String>,
    text: String,
    dns: PreparedDnsDoc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PreparedDnsDoc {
    updated_at: String,
    addresses: BTreeMap<String, Vec<String>>,
    previous_addresses: BTreeMap<String, Vec<String>>,
    cached: bool,
    #[serde(default = "default_true")]
    complete: bool,
}

pub fn save_prepared_plan(
    path: &Path,
    source: &str,
    options: &SyncOptions,
    list: &ParsedImportList,
    dns: &DnsResolution,
    protected_ips: &BTreeSet<Ipv4Addr>,
) -> Result<()> {
    let mut addrs = BTreeMap::new();
    let mut prev = BTreeMap::new();
    for d in &list.domains {
        if let Some(ips) = dns.addresses.get(d) {
            addrs.insert(d.clone(), ips.clone());
        }
        if let Some(ips) = dns.previous_addresses.get(d) {
            prev.insert(d.clone(), ips.clone());
        }
    }
    let doc = PreparedPlanDoc {
        version: 1,
        created_at: Utc::now().to_rfc3339(),
        source: source.to_string(),
        lite: options.lite,
        no_local_subnets: options.no_local_subnets,
        youtube_ingest_direct: options.youtube_ingest_direct,
        dns_cache_hours: options.dns_cache_hours,
        protected_fingerprint: fingerprint_protected_ips(protected_ips),
        requested_domains: domains_needing_client_dns(list, options.youtube_ingest_direct),
        text: list.raw_text.clone(),
        dns: PreparedDnsDoc {
            updated_at: dns.updated_at.clone(),
            addresses: addrs,
            previous_addresses: prev,
            cached: dns.cached,
            complete: dns.complete,
        },
    };
    atomic_write_private(path, &json_bytes(&doc)?)
}

fn validate_prepared_address_map(
    map: &BTreeMap<String, Vec<String>>,
    allowed_domains: &HashSet<&str>,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut out = BTreeMap::new();
    for (domain, ips) in map {
        if !allowed_domains.contains(domain.as_str()) {
            return Err(AppError::Update(
                "Подготовленный DNS содержит домен вне списка.".to_string(),
            ));
        }
        let clean = filter_public_ipv4_strings(ips);
        if clean.len() != ips.len() {
            return Err(AppError::Update(
                "Подготовленный DNS содержит некорректный или непубличный IPv4.".to_string(),
            ));
        }
        if !clean.is_empty() {
            out.insert(domain.clone(), clean);
        }
    }
    Ok(out)
}

fn domains_needing_client_dns(list: &ParsedImportList, youtube_ingest_direct: bool) -> Vec<String> {
    list.domains
        .iter()
        .filter(|d| {
            !list.domain_addresses.contains_key(*d)
                || (youtube_ingest_direct && YOUTUBE_INGEST_DOMAINS.contains(&d.as_str()))
        })
        .cloned()
        .collect()
}

pub fn load_prepared_plan(
    path: &Path,
    source: &str,
    options: &SyncOptions,
    protected_ips: &BTreeSet<Ipv4Addr>,
    cache_path: &Path,
) -> Result<(ParsedImportList, DnsResolution)> {
    let meta = fs::metadata(path)?;
    if meta.len() > (4 * MAX_LIST_BYTES) as u64 {
        return Err(AppError::Update(
            "Подготовленный план превышает допустимый размер.".to_string(),
        ));
    }
    let raw = fs::read_to_string(path)?;
    let saved: PreparedPlanDoc = serde_json::from_str(strip_utf8_bom(&raw))?;
    if saved.version != 1
        || saved.source != source
        || saved.lite != options.lite
        || saved.no_local_subnets != options.no_local_subnets
        || saved.youtube_ingest_direct != options.youtube_ingest_direct
        || saved.dns_cache_hours != options.dns_cache_hours
    {
        return Err(AppError::Update(
            "Подготовленный план не соответствует параметрам запуска.".to_string(),
        ));
    }
    let created = DateTime::parse_from_rfc3339(&saved.created_at)
        .map_err(|_| AppError::Update("Некорректное время подготовленного плана.".to_string()))?;
    let age = Utc::now().signed_duration_since(created.with_timezone(&Utc));
    if age.num_seconds() < 0 || age.num_minutes() >= 15 {
        return Err(AppError::Update(
            "Подготовленный план устарел; повторите установку для новой проверки.".to_string(),
        ));
    }
    if saved.text.len() > MAX_LIST_BYTES {
        return Err(AppError::Update(
            "Подготовленный список слишком велик.".to_string(),
        ));
    }
    let mut list = parse_import_list(&saved.text, source, protected_ips)?;
    if options.youtube_ingest_direct {
        let mut doms: BTreeSet<String> = list.domains.into_iter().collect();
        for yt in YOUTUBE_INGEST_DOMAINS {
            doms.insert(yt.to_string());
        }
        list.domains = doms.into_iter().collect();
    }

    let allowed: HashSet<&str> = list.domains.iter().map(String::as_str).collect();
    let mut addresses = validate_prepared_address_map(&saved.dns.addresses, &allowed)?;
    let mut previous = validate_prepared_address_map(&saved.dns.previous_addresses, &allowed)?;

    let updated_dt = DateTime::parse_from_rfc3339(&saved.dns.updated_at).map_err(|_| {
        AppError::Update("Некорректное время DNS в подготовленном плане.".to_string())
    })?;
    let dns_age = Utc::now().signed_duration_since(updated_dt.with_timezone(&Utc));
    if dns_age.num_seconds() < 0 {
        return Err(AppError::Update(
            "Подготовленный DNS содержит время из будущего.".to_string(),
        ));
    }
    let max_age_mins = if options.dns_cache_hours > 0 {
        (options.dns_cache_hours as i64) * 60
    } else {
        15
    };
    let need_dns = domains_needing_client_dns(&list, options.youtube_ingest_direct);
    let prep_set: HashSet<&str> = saved.requested_domains.iter().map(String::as_str).collect();
    let missing_dns: Vec<String> = need_dns
        .iter()
        .filter(|d| !prep_set.contains(d.as_str()))
        .cloned()
        .collect();
    let fingerprint_changed = !saved.protected_fingerprint.is_empty()
        && saved.protected_fingerprint != fingerprint_protected_ips(protected_ips);

    let dns = if dns_age.num_minutes() >= max_age_mins || !saved.dns.complete {
        resolve_client_domains(&need_dns, cache_path, options.dns_cache_hours, 45, 24)
    } else if (fingerprint_changed || saved.requested_domains.is_empty()) && !missing_dns.is_empty()
    {
        let delta = resolve_client_domains(&missing_dns, cache_path, 0, 30, 16);
        addresses.extend(delta.addresses);
        for (k, v) in delta.previous_addresses {
            previous.entry(k).or_insert(v);
        }
        DnsResolution {
            addresses,
            previous_addresses: previous,
            updated_at: saved.dns.updated_at,
            cached: false,
            complete: delta.complete,
        }
    } else {
        DnsResolution {
            addresses,
            previous_addresses: previous,
            updated_at: saved.dns.updated_at,
            cached: saved.dns.cached,
            complete: saved.dns.complete,
        }
    };
    println!("Использую список и DNS из предварительной проверки установщика.");
    Ok((list, dns))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TransactionJournal {
    #[serde(default = "default_version")]
    version: u32,
    phase: String,
    session: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_backup: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_state: Option<RoutingState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    desired_state: Option<RoutingState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_managed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    desired_managed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protected_hash: Option<String>,
}

fn default_version() -> u32 {
    1
}

fn parse_journal_session(val: &serde_json::Value) -> Result<SessionState> {
    let Some(obj) = val.as_object() else {
        return Err(AppError::Update(
            "transaction journal не содержит Amnezia session".to_string(),
        ));
    };
    // Совместимость со старым форматом Windows (`gui_running`, `connected`) и macOS (`was_running`, `was_connected`).
    let gui_running = obj
        .get("gui_running")
        .or_else(|| obj.get("was_running"))
        .and_then(|v| v.as_bool())
        .ok_or_else(|| {
            AppError::Update("transaction journal содержит неполную Amnezia session".to_string())
        })?;
    let connected = obj
        .get("connected")
        .or_else(|| obj.get("was_connected"))
        .and_then(|v| v.as_bool())
        .ok_or_else(|| {
            AppError::Update("transaction journal содержит неполную Amnezia session".to_string())
        })?;
    let auto_connect = obj
        .get("auto_connect")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| {
            AppError::Update("transaction journal содержит неполную Amnezia session".to_string())
        })?;
    let server_index = obj
        .get("server_index")
        .or_else(|| obj.get("default_server_index"))
        .and_then(|v| v.as_i64())
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| {
            AppError::Update("transaction journal содержит неполную Amnezia session".to_string())
        })?;

    Ok(SessionState {
        gui_running,
        connected,
        auto_connect,
        server_index,
    })
}

pub fn load_string_list(path: &Path) -> Result<Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path).map_err(|e| {
        AppError::Update(format!(
            "не удалось прочитать state {}: {e}",
            path.display()
        ))
    })?;
    let list: Vec<String> = serde_json::from_str(strip_utf8_bom(&raw))
        .map_err(|_| AppError::Update(format!("неверный формат state {}", path.display())))?;
    Ok(list)
}

pub fn assert_safe_amnezia_restart(
    session: &SessionState,
    allow_vpn_reconnect: bool,
) -> Result<()> {
    if !session.gui_running && !session.connected {
        return Ok(());
    }
    if allow_vpn_reconnect {
        eprintln!(
            "ВНИМАНИЕ: разрешён перезапуск Amnezia: штатное отключение снимает KillSwitch. До восстановления VPN возможен прямой трафик."
        );
        return Ok(());
    }
    Err(AppError::UpdateDeferred(
        "Обновление отложено: AmneziaVPN или туннель работают. Автоматическое отключение VPN запрещено независимо от KillSwitch. Для разового осознанного переподключения используйте --allow-vpn-reconnect."
            .to_string(),
    ))
}

pub fn recover_pending_transaction(
    backend: &dyn PlatformBackend,
    state_dir: &Path,
    allow_vpn_reconnect: bool,
    keep_clients_open: bool,
) -> Result<()> {
    recover_pending_transaction_with_policy(
        backend,
        state_dir,
        allow_vpn_reconnect,
        keep_clients_open,
        false,
    )
}

fn recover_pending_transaction_with_policy(
    backend: &dyn PlatformBackend,
    state_dir: &Path,
    allow_vpn_reconnect: bool,
    keep_clients_open: bool,
    no_restart: bool,
) -> Result<()> {
    let journal_path = state_dir.join(backend.journal_filename());
    if !journal_path.exists() {
        return Ok(());
    }
    let raw = fs::read_to_string(&journal_path).map_err(|e| {
        AppError::Update(format!(
            "повреждён transaction journal {}: {e}",
            journal_path.display()
        ))
    })?;
    let journal: TransactionJournal = serde_json::from_str(strip_utf8_bom(&raw)).map_err(|e| {
        AppError::Update(format!(
            "повреждён transaction journal {}: {e}",
            journal_path.display()
        ))
    })?;
    if journal.version != 1 {
        return Err(AppError::Update(format!(
            "неподдерживаемая версия transaction journal: {}",
            journal.version
        )));
    }
    let saved_session = parse_journal_session(&journal.session)?;
    let managed_path = state_dir.join(backend.managed_filename());

    if journal.phase == "stopping" || journal.phase == "restoring" {
        if no_restart && (saved_session.gui_running || saved_session.connected) {
            return Err(AppError::Update(
                "Указан --no-restart, но требуется перезапуск AmneziaVPN для завершения прерванной транзакции."
                    .to_string(),
            ));
        }
        backend.restore_amnezia(&saved_session)?;
        remove_file_if_exists(&journal_path)?;
        println!("Восстановлена AmneziaVPN после прерванной подготовки");
        return Ok(());
    }

    if journal.phase != "writing" {
        return Err(AppError::Update(format!(
            "transaction journal содержит неизвестную фазу {:?}",
            journal.phase
        )));
    }

    let previous_managed = journal.previous_managed.clone().ok_or_else(|| {
        AppError::Update("transaction journal содержит неполный managed state".to_string())
    })?;
    let desired_managed = journal.desired_managed.clone().ok_or_else(|| {
        AppError::Update("transaction journal не содержит desired_managed".to_string())
    })?;

    let raw_backup = if let Some(ref inline) = journal.raw_backup {
        inline.clone()
    } else if let Some(ref backup_file) = journal.backup {
        let p = Path::new(backup_file);
        if !p.is_file() {
            return Err(AppError::Update(format!(
                "journal указывает на отсутствующий backup: {backup_file}"
            )));
        }
        let b_raw = fs::read_to_string(p)?;
        serde_json::from_str(strip_utf8_bom(&b_raw))?
    } else if let Some(ref prev_st) = journal.previous_state {
        serde_json::to_value(prev_st)?
    } else {
        return Err(AppError::Update(
            "transaction journal не содержит данных для отката".to_string(),
        ));
    };

    let current_state_opt = backend.read_routing_state().ok();
    let current_session = backend.inspect_session(saved_session.server_index)?;
    let pre_hash = match journal.protected_hash.clone() {
        Some(h) => h,
        None => backend.protected_servers_hash()?,
    };

    if let (Some(current_state), Some(desired_st)) = (&current_state_opt, &journal.desired_state) {
        if current_state == desired_st && backend.protected_servers_hash()? == pre_hash {
            atomic_write_private(&managed_path, &json_bytes(&desired_managed)?)?;
            remove_file_if_exists(&state_dir.join("deferred-update.json"))?;
            remove_file_if_exists(&state_dir.join("deferred-import.json"))?;
            if !(no_restart && !saved_session.gui_running && !saved_session.connected) {
                backend.restore_amnezia(&saved_session)?;
            }
            remove_file_if_exists(&journal_path)?;
            println!("Восстановлен commit незавершённой routing-транзакции");
            return Ok(());
        }
    }
    if let (Some(current_state), Some(prev_st)) = (&current_state_opt, &journal.previous_state) {
        if current_state == prev_st && backend.protected_servers_hash()? == pre_hash {
            atomic_write_private(&managed_path, &json_bytes(&previous_managed)?)?;
            if !(no_restart && !saved_session.gui_running && !saved_session.connected) {
                backend.restore_amnezia(&saved_session)?;
            }
            remove_file_if_exists(&journal_path)?;
            println!("Отменена незавершённая routing-транзакция");
            return Ok(());
        }
    }

    // Сохраняем независимые ручные записи, которые пользователь мог добавить после сбоя (3-way).
    let mut post_crash_manual: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(ref cur) = current_state_opt {
        let prev_keys: HashSet<&str> = journal
            .previous_state
            .as_ref()
            .map(|s| s.sites.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let des_keys: HashSet<&str> = journal
            .desired_state
            .as_ref()
            .map(|s| s.sites.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let owned_union: HashSet<&str> = previous_managed
            .iter()
            .chain(desired_managed.iter())
            .map(String::as_str)
            .collect();
        for (k, v) in &cur.sites {
            if !prev_keys.contains(k.as_str())
                && !des_keys.contains(k.as_str())
                && !owned_union.contains(k.as_str())
            {
                post_crash_manual.insert(k.clone(), v.clone());
            }
        }
    }

    if no_restart {
        backend.validate_session_for_mutation(&current_session, true)?;
    }
    assert_safe_amnezia_restart(&current_session, allow_vpn_reconnect)?;
    backend.validate_session_for_mutation(&current_session, no_restart)?;
    backend.close_privacy_clients(state_dir, keep_clients_open, allow_vpn_reconnect)?;

    let recovery_session = if current_session.gui_running || current_session.connected {
        current_session.clone()
    } else {
        saved_session
    };

    let mut stop_attempted = false;
    if !no_restart && (current_session.gui_running || current_session.connected) {
        stop_attempted = true;
        if let Err(stop_err) = backend.stop_amnezia(
            &current_session,
            state_dir,
            keep_clients_open,
            allow_vpn_reconnect,
        ) {
            let _ = backend.restore_amnezia(&current_session);
            return Err(stop_err);
        }
    }

    let rollback_result = (|| -> Result<()> {
        backend.assert_amnezia_stopped(state_dir, keep_clients_open, allow_vpn_reconnect)?;
        backend.restore_raw_settings(&raw_backup, &pre_hash)?;
        if !post_crash_manual.is_empty() {
            let mut merged_prev = backend.read_routing_state()?;
            for (k, v) in post_crash_manual {
                merged_prev.sites.entry(k).or_insert(v);
            }
            backend.write_and_verify_routing_state(&merged_prev, &pre_hash)?;
        }
        backend.assert_amnezia_stopped(state_dir, keep_clients_open, allow_vpn_reconnect)?;
        atomic_write_private(&managed_path, &json_bytes(&previous_managed)?)?;
        let restoring_journal = TransactionJournal {
            version: 1,
            phase: "restoring".to_string(),
            session: serde_json::to_value(&recovery_session)?,
            raw_backup: None,
            backup: None,
            previous_state: None,
            desired_state: None,
            previous_managed: None,
            desired_managed: None,
            protected_hash: None,
        };
        atomic_write_private(&journal_path, &json_bytes(&restoring_journal)?)?;
        Ok(())
    })();

    rollback_result?;

    if !no_restart && (stop_attempted || recovery_session.gui_running || recovery_session.connected)
    {
        backend.restore_amnezia(&recovery_session)?;
    }
    remove_file_if_exists(&journal_path)?;
    println!("Выполнен rollback незавершённой routing-транзакции");
    Ok(())
}

pub fn execute_routing_transaction(
    backend: &dyn PlatformBackend,
    state_dir: &Path,
    entries: &[String],
    domain_addresses: &BTreeMap<String, Vec<String>>,
    options: &SyncOptions,
) -> Result<(bool, usize)> {
    let managed_path = state_dir.join(backend.managed_filename());
    let journal_path = state_dir.join(backend.journal_filename());

    let protected_ips = load_protected_ips(&state_dir.join("protected-ips.json"))?;
    let current = backend.read_routing_state()?;
    let previous_managed = load_string_list(&managed_path)?;
    let desired_sites = merge_desired_sites(
        &current.sites,
        &previous_managed,
        entries,
        domain_addresses,
        options.replace_all,
    )?;
    validate_sites_against_protected_ips(&desired_sites, &protected_ips)?;
    let owned_entries = compute_owned_entries(
        &current.sites,
        &previous_managed,
        entries,
        options.replace_all,
    );
    let manual_count = desired_sites.len().saturating_sub(owned_entries.len());

    let desired_state = RoutingState {
        sites: desired_sites,
        mode: Some(ROUTE_MODE_VPN_ALL_EXCEPT_SITES),
        enabled: Some(true),
    };

    if current == desired_state {
        atomic_write_private(&managed_path, &json_bytes(&owned_entries)?)?;
        if !options.apply_deferred {
            remove_file_if_exists(&state_dir.join("deferred-update.json"))?;
            remove_file_if_exists(&state_dir.join("deferred-import.json"))?;
        }
        return Ok((false, manual_count));
    }

    let session = backend.inspect_session(options.server_index)?;
    if options.no_restart {
        backend.validate_session_for_mutation(&session, true)?;
    }
    assert_safe_amnezia_restart(&session, options.allow_vpn_reconnect)?;
    backend.validate_session_for_mutation(&session, options.no_restart)?;

    backend.close_privacy_clients(
        state_dir,
        options.keep_clients_open,
        options.allow_vpn_reconnect,
    )?;

    let stopping_journal = TransactionJournal {
        version: 1,
        phase: "stopping".to_string(),
        session: serde_json::to_value(&session)?,
        raw_backup: None,
        backup: None,
        previous_state: None,
        desired_state: None,
        previous_managed: None,
        desired_managed: None,
        protected_hash: None,
    };
    atomic_write_private(&journal_path, &json_bytes(&stopping_journal)?)?;

    let mut stop_attempted = false;
    if !options.no_restart && (session.gui_running || session.connected) {
        stop_attempted = true;
        if let Err(err) = backend.stop_amnezia(
            &session,
            state_dir,
            options.keep_clients_open,
            options.allow_vpn_reconnect,
        ) {
            if matches!(err, AppError::SessionChanged(_)) {
                let _ = remove_file_if_exists(&journal_path);
            } else {
                let _ = backend.restore_amnezia(&session);
                let _ = remove_file_if_exists(&journal_path);
            }
            return Err(err);
        }
    }

    let mut route_resolved = false;
    let tx_outcome = (|| -> Result<usize> {
        backend.assert_amnezia_stopped(
            state_dir,
            options.keep_clients_open,
            options.allow_vpn_reconnect,
        )?;

        // Перечитываем настройки после полного выхода GUI (сброс кэша QSettings на диск).
        let fresh_current = backend.read_routing_state()?;
        let fresh_desired_sites = merge_desired_sites(
            &fresh_current.sites,
            &previous_managed,
            entries,
            domain_addresses,
            options.replace_all,
        )?;
        validate_sites_against_protected_ips(&fresh_desired_sites, &protected_ips)?;
        let fresh_owned = compute_owned_entries(
            &fresh_current.sites,
            &previous_managed,
            entries,
            options.replace_all,
        );
        let fresh_manual = fresh_desired_sites.len().saturating_sub(fresh_owned.len());
        let fresh_desired = RoutingState {
            sites: fresh_desired_sites,
            mode: Some(ROUTE_MODE_VPN_ALL_EXCEPT_SITES),
            enabled: Some(true),
        };

        let raw_backup = backend.snapshot_raw_settings()?;
        let pre_hash = backend.protected_servers_hash()?;

        let writing_journal = TransactionJournal {
            version: 1,
            phase: "writing".to_string(),
            session: serde_json::to_value(&session)?,
            raw_backup: Some(raw_backup.clone()),
            backup: None,
            previous_state: Some(fresh_current),
            desired_state: Some(fresh_desired.clone()),
            previous_managed: Some(previous_managed.clone()),
            desired_managed: Some(fresh_owned.clone()),
            protected_hash: Some(pre_hash.clone()),
        };
        atomic_write_private(&journal_path, &json_bytes(&writing_journal)?)?;

        let write_attempt = (|| -> Result<()> {
            backend.assert_amnezia_stopped(
                state_dir,
                options.keep_clients_open,
                options.allow_vpn_reconnect,
            )?;
            backend.write_and_verify_routing_state(&fresh_desired, &pre_hash)?;
            backend.assert_amnezia_stopped(
                state_dir,
                options.keep_clients_open,
                options.allow_vpn_reconnect,
            )?;
            atomic_write_private(&managed_path, &json_bytes(&fresh_owned)?)?;
            remove_file_if_exists(&state_dir.join("deferred-update.json"))?;
            remove_file_if_exists(&state_dir.join("deferred-import.json"))?;
            route_resolved = true;
            Ok(())
        })();

        if let Err(write_err) = write_attempt {
            let rollback_attempt = (|| -> Result<()> {
                backend.close_privacy_clients(
                    state_dir,
                    options.keep_clients_open,
                    options.allow_vpn_reconnect,
                )?;
                backend.assert_amnezia_stopped(
                    state_dir,
                    options.keep_clients_open,
                    options.allow_vpn_reconnect,
                )?;
                backend.restore_raw_settings(&raw_backup, &pre_hash)?;
                backend.assert_amnezia_stopped(
                    state_dir,
                    options.keep_clients_open,
                    options.allow_vpn_reconnect,
                )?;
                atomic_write_private(&managed_path, &json_bytes(&previous_managed)?)?;
                route_resolved = true;
                Ok(())
            })();
            if let Err(rb_err) = rollback_attempt {
                return Err(AppError::Update(format!(
                    "АВАРИЯ: routing rollback не удался; journal сохранён: {rb_err} (причина: {write_err})"
                )));
            }
            return Err(write_err);
        }

        Ok(fresh_manual)
    })();

    if !route_resolved {
        return tx_outcome.map(|m| (true, m));
    }

    let restoring_journal = TransactionJournal {
        version: 1,
        phase: "restoring".to_string(),
        session: serde_json::to_value(&session)?,
        raw_backup: None,
        backup: None,
        previous_state: None,
        desired_state: None,
        previous_managed: None,
        desired_managed: None,
        protected_hash: None,
    };
    atomic_write_private(&journal_path, &json_bytes(&restoring_journal)?)?;

    let restore_outcome = if stop_attempted {
        backend.restore_amnezia(&session)
    } else {
        Ok(())
    };

    if restore_outcome.is_ok() {
        remove_file_if_exists(&journal_path)?;
    }
    let final_manual = tx_outcome?;
    restore_outcome?;

    Ok((true, final_manual))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeferredUpdateDoc {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    deferred: bool,
    source: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    replace_all: bool,
    #[serde(default)]
    entry_count: usize,
    entries: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    domain_addresses: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    deferred_at: String,
    #[serde(default)]
    checked_at: String,
}

pub fn run_sync(backend: &dyn PlatformBackend, options: &SyncOptions) -> Result<()> {
    if options.keep_clients_open && !options.allow_vpn_reconnect {
        return Err(AppError::Update(
            "--keep-clients-open требует разового --allow-vpn-reconnect".to_string(),
        ));
    }
    if options.dry_run && options.recover_only {
        return Err(AppError::Update(
            "--dry-run и --recover-only нельзя совмещать.".to_string(),
        ));
    }
    if options.apply_deferred
        && (options.dry_run
            || options.recover_only
            || options.prepared_plan.is_some()
            || options.allow_vpn_reconnect
            || options.keep_clients_open)
    {
        return Err(AppError::Update(
            "--apply-deferred применяется отдельно до старта AmneziaVPN и не совмещается с другими режимами."
                .to_string(),
        ));
    }
    if options.prepared_plan.is_some() && options.recover_only {
        return Err(AppError::Update(
            "--prepared-plan предназначен только для проверки или применения списка.".to_string(),
        ));
    }

    if options.keep_clients_open {
        eprintln!(
            "ВНИМАНИЕ: разово разрешено не закрывать Claude/ChatGPT/Codex; во время переподключения VPN без App VPN Guard их трафик может пойти напрямую."
        );
    }

    let state_dir = options
        .state_dir
        .clone()
        .unwrap_or_else(|| backend.default_state_dir());
    let deferred_path = state_dir.join("deferred-update.json");
    let deferred_import_path = state_dir.join("deferred-import.json");
    let journal_check_path = state_dir.join(backend.journal_filename());
    let status_path = state_dir.join("status.json");
    let dns_cache_path = state_dir.join("dns-cache.json");
    let import_snapshot_path = state_dir.join("amnezia-split-routes.json");

    // Быстрый выход без аллокаций и блокировок, только если нет ни отложенного обновления, ни незавершённого журнала.
    if options.apply_deferred && !deferred_path.is_file() && !journal_check_path.is_file() {
        return Ok(());
    }

    assert_qt_codec()?;
    if !options.dry_run {
        fs::create_dir_all(&state_dir)?;
    }

    let _lock_guard = match backend.acquire_lock(&state_dir) {
        Ok(Some(guard)) => guard,
        Ok(None) => {
            if options.dry_run || options.recover_only || options.prepared_plan.is_some() {
                return Err(AppError::Update(
                    "Другой экземпляр amnezia-route-sync уже работает; дождитесь его завершения."
                        .to_string(),
                ));
            }
            println!("Другой экземпляр amnezia-route-sync уже работает, пропускаю запуск.");
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    let app_version = match backend.verify_app_installed() {
        Ok(v) => v,
        Err(err) if options.dry_run || options.recover_only => {
            eprintln!("ПРЕДУПРЕЖДЕНИЕ: {err}");
            "не установлена".to_string()
        }
        Err(err) => return Err(err),
    };

    if !options.dry_run {
        recover_pending_transaction_with_policy(
            backend,
            &state_dir,
            options.allow_vpn_reconnect,
            options.keep_clients_open,
            options.no_restart,
        )?;
    }
    if options.recover_only {
        println!("Recovery завершён; незавершённых routing-транзакций нет.");
        return Ok(());
    }

    let protected_path = state_dir.join("protected-ips.json");
    let protected_ips = load_protected_ips(&protected_path)?;

    if options.apply_deferred {
        if !deferred_path.is_file() {
            return Ok(());
        }
        let session_now = backend.inspect_session(options.server_index)?;
        if session_now.gui_running || session_now.connected {
            println!("Отложенный список сохранён: AmneziaVPN уже запущена.");
            return Ok(());
        }
        let raw = fs::read_to_string(&deferred_path)?;
        let deferred: DeferredUpdateDoc = serde_json::from_str(strip_utf8_bom(&raw))
            .map_err(|_| AppError::Update("Некорректный файл deferred-update.json".to_string()))?;
        if deferred.version != 1
            || deferred.entries.is_empty()
            || (deferred.entry_count != 0 && deferred.entry_count != deferred.entries.len())
        {
            return Err(AppError::Update(
                "Некорректный файл deferred-update.json".to_string(),
            ));
        }
        let mut deferred_domains = BTreeSet::new();
        let mut public_cidrs = Vec::with_capacity(deferred.entries.len());
        let mut has_local_sub = [false; 3];
        for raw_entry in &deferred.entries {
            let trimmed = raw_entry.trim();
            if trimmed.is_empty() {
                return Err(AppError::Update(
                    "Пустая запись в deferred-update.json".to_string(),
                ));
            }
            if let Some(pos) = PRIVATE_SUBNET_RANGES.iter().position(|&r| r == trimmed) {
                has_local_sub[pos] = true;
            } else if trimmed.contains('/') {
                let c = Ipv4Cidr::parse_strict(trimmed).map_err(|_| {
                    AppError::Update(format!(
                        "Недопустимая запись в deferred-update.json: {trimmed}"
                    ))
                })?;
                if c.prefix < MIN_PREFIXLEN || !c.is_global() {
                    return Err(AppError::Update(format!(
                        "Недопустимая или непубличная сеть в deferred-update.json: {trimmed}"
                    )));
                }
                public_cidrs.push(c);
            } else if is_strict_ascii_hostname(trimmed) {
                deferred_domains.insert(trimmed.to_string());
            } else {
                return Err(AppError::Update(format!(
                    "Недопустимая запись в deferred-update.json: {trimmed}"
                )));
            }
        }
        let carved_public = collapse_cidrs_bounded(
            carve_protected_ips(public_cidrs, &protected_ips),
            MIN_PREFIXLEN,
        );
        for c in &carved_public {
            for &prot in &protected_ips {
                if c.contains_addr(prot) {
                    return Err(AppError::Update(format!(
                        "Защищённый IP {prot} попал в отложенную сеть {c}"
                    )));
                }
            }
        }
        if !(MIN_ROUTES..=MAX_EFFECTIVE_ROUTES_CLIENT).contains(&carved_public.len()) {
            return Err(AppError::Update(format!(
                "Недопустимое число маршрутов в deferred-update.json: {}",
                carved_public.len()
            )));
        }
        let covered_addrs: u64 = carved_public.iter().map(|c| c.num_addresses()).sum();
        if covered_addrs > MAX_ADDRESSES {
            return Err(AppError::Update(format!(
                "Отложенный список покрывает слишком много IPv4-адресов: {covered_addrs}"
            )));
        }
        let max_deferred_entries = if backend.uses_domain_compaction() {
            MAX_EFFECTIVE_ROUTES_CLIENT
        } else {
            MAX_ENTRIES
        };
        let eff_routes = deferred_domains.len() + carved_public.len();
        if !(MIN_ROUTES..=max_deferred_entries).contains(&eff_routes) {
            return Err(AppError::Update(format!(
                "Недопустимое число публичных записей в deferred-update.json: {eff_routes}"
            )));
        }
        let mut validated_dom_addrs = BTreeMap::new();
        for (dom, ips) in &deferred.domain_addresses {
            if deferred_domains.contains(dom) {
                let clean: Vec<String> = filter_public_ipv4_strings(ips)
                    .into_iter()
                    .filter(|s| {
                        parse_canonical_ipv4(s)
                            .map(|ip| !protected_ips.contains(&ip))
                            .unwrap_or(false)
                    })
                    .collect();
                if !clean.is_empty() {
                    validated_dom_addrs.insert(dom.clone(), clean);
                }
            }
        }
        let local_subs: Vec<String> = PRIVATE_SUBNET_RANGES
            .iter()
            .enumerate()
            .filter(|&(i, _)| has_local_sub[i])
            .map(|(_, &r)| r.to_string())
            .collect();
        let domain_cnt = deferred_domains.len();
        let cidr_cnt = carved_public.len();
        let mut validated_entries = Vec::with_capacity(domain_cnt + cidr_cnt + local_subs.len());
        validated_entries.extend(deferred_domains);
        validated_entries.extend(carved_public.iter().map(ToString::to_string));
        validated_entries.extend(local_subs.iter().cloned());

        let mut effective_opts = options.clone();
        effective_opts.replace_all = options.replace_all || deferred.replace_all;
        let (changed, manual_count) = execute_routing_transaction(
            backend,
            &state_dir,
            &validated_entries,
            &validated_dom_addrs,
            &effective_opts,
        )?;

        let import_items: Vec<serde_json::Value> = validated_entries
            .iter()
            .map(|e| serde_json::json!({ "hostname": e, "ip": "" }))
            .collect();
        atomic_write_private(&import_snapshot_path, &json_bytes(&import_items)?)?;

        let mut status = IndexMap::new();
        status.insert("changed", serde_json::json!(changed));
        status.insert("source", serde_json::json!(deferred.source));
        status.insert("domain_count", serde_json::json!(domain_cnt));
        status.insert("cidr_count", serde_json::json!(cidr_cnt));
        status.insert("effective_route_count", serde_json::json!(eff_routes));
        status.insert("active_routes_verified", serde_json::json!(false));
        status.insert("local_subnets", serde_json::json!(local_subs));
        status.insert("entry_count", serde_json::json!(validated_entries.len()));
        status.insert("manual_entries_preserved", serde_json::json!(manual_count));
        status.insert("app_version", serde_json::json!(app_version));
        status.insert("updated_at", serde_json::json!(Utc::now().to_rfc3339()));
        atomic_write_private(&status_path, &json_bytes(&status)?)?;
        remove_file_if_exists(&deferred_path)?;
        remove_file_if_exists(&deferred_import_path)?;
        println!(
            "Отложенный список RU Direct применён до запуска VPN: {} записей (ручных сохранено: {manual_count}).",
            validated_entries.len()
        );
        return Ok(());
    }

    backend.warn_broken_ipv6();

    let source = options
        .source
        .clone()
        .unwrap_or_else(|| backend.default_list_url(options.lite).to_string());

    let use_compaction = backend.uses_domain_compaction();

    let (mut list, dns_opt) = match options.prepared_plan.as_ref().filter(|_| !options.dry_run) {
        Some(prep_path) => {
            let (l, d) =
                load_prepared_plan(prep_path, &source, options, &protected_ips, &dns_cache_path)?;
            (l, Some(d))
        }
        None => {
            let text = fetch_source_text(&source)?;
            let mut l = parse_import_list(&text, &source, &protected_ips)?;
            if options.youtube_ingest_direct {
                let mut doms: BTreeSet<String> = l.domains.into_iter().collect();
                for yt in YOUTUBE_INGEST_DOMAINS {
                    doms.insert(yt.to_string());
                }
                l.domains = doms.into_iter().collect();
            }
            let d = if use_compaction {
                let need_dns = domains_needing_client_dns(&l, options.youtube_ingest_direct);
                Some(resolve_client_domains(
                    &need_dns,
                    &dns_cache_path,
                    options.dns_cache_hours,
                    45,
                    24,
                ))
            } else {
                None
            };
            (l, d)
        }
    };

    println!(
        "Проверено {} доменов и {} сетей IPv4 для AmneziaVPN {app_version}",
        list.domains.len(),
        list.cidrs.len()
    );

    let local_subnets: Vec<String> = if backend.default_local_subnets() && !options.no_local_subnets
    {
        let subs: Vec<String> = PRIVATE_SUBNET_RANGES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        println!("Локальные подсети мимо VPN: {}", subs.join(", "));
        subs
    } else {
        Vec::new()
    };

    let (entries, plan_opt, skipped_domains) = if use_compaction {
        let dns = dns_opt.as_ref().unwrap();
        let covered_domains = list
            .domains
            .iter()
            .filter(|d| list.domain_addresses.contains_key(*d) || dns.addresses.contains_key(*d))
            .count();
        println!(
            "DNS: {} из {} доменов с публичными IPv4 (локальный дорезолв: {}, кэш: {})",
            covered_domains,
            list.domains.len(),
            dns.addresses.len(),
            dns.cached
        );
        let current_sites = backend.read_routing_state()?.sites;
        let prev_managed = load_string_list(&state_dir.join(backend.managed_filename()))?;
        let plan = compute_compacted_route_plan(
            &list,
            dns,
            &current_sites,
            &prev_managed,
            options.youtube_ingest_direct,
            &protected_ips,
        )?;
        println!(
            "Маршруты после DNS: {} -> {}; убрано повторов и перекрытий: {}",
            plan.input_route_count,
            plan.entries.len(),
            plan.removed_route_count
        );
        if plan.unresolved_domain_count > 0 {
            eprintln!(
                "ПРЕДУПРЕЖДЕНИЕ: {} доменов без известных IPv4 пропущены; их готовые BGP-сети сохранены.",
                plan.unresolved_domain_count
            );
        }
        let mut combined = plan.entries.clone();
        combined.extend(local_subnets.iter().cloned());
        (combined, Some(plan), 0usize)
    } else {
        let mut skipped = 0usize;
        if !options.with_domains && !list.domains.is_empty() {
            skipped = list.domains.len();
            if options.dry_run {
                println!(
                    "Домены ({skipped}) на {} не применяются: Amnezia маршрутизирует только IP",
                    backend.platform_name()
                );
            }
            list.domains.clear();
        }
        let mut combined = list.domains.clone();
        combined.extend(list.cidrs.iter().cloned());
        combined.extend(local_subnets.iter().cloned());
        (combined, None, skipped)
    };

    let effective_domain_addresses: BTreeMap<String, Vec<String>> = if use_compaction {
        BTreeMap::new()
    } else {
        let kept_doms: HashSet<&str> = list.domains.iter().map(String::as_str).collect();
        list.domain_addresses
            .iter()
            .filter(|(k, _)| kept_doms.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };

    if options.dry_run {
        if let Some(ref prep_path) = options.prepared_plan {
            let empty_dns = DnsResolution {
                addresses: BTreeMap::new(),
                previous_addresses: BTreeMap::new(),
                updated_at: Utc::now().to_rfc3339(),
                cached: false,
                complete: true,
            };
            save_prepared_plan(
                prep_path,
                &source,
                options,
                &list,
                dns_opt.as_ref().unwrap_or(&empty_dns),
                &protected_ips,
            )?;
        }
        return Ok(());
    }

    let write_dns_cache = |dns: &DnsResolution, plan: &ManagedRoutePlan| -> Result<()> {
        let mut merged_history: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Ok(raw) = fs::read_to_string(&dns_cache_path) {
            if let Ok(prev_cache) = serde_json::from_str::<DnsCacheDoc>(strip_utf8_bom(&raw)) {
                for (k, v) in prev_cache.addresses {
                    let clean = filter_public_ipv4_strings(&v);
                    if !clean.is_empty() {
                        merged_history.insert(k, clean);
                    }
                }
                for (k, v) in prev_cache.last_known_addresses {
                    let clean = filter_public_ipv4_strings(&v);
                    if !clean.is_empty() {
                        merged_history.insert(k, clean);
                    }
                }
            }
        }
        for (k, v) in &plan.domain_addresses {
            let clean = filter_public_ipv4_strings(v);
            if !clean.is_empty() {
                merged_history.insert(k.clone(), clean);
            }
        }
        while merged_history.len() > MAX_ENTRIES {
            if let Some(first_key) = merged_history.keys().next().cloned() {
                merged_history.remove(&first_key);
            } else {
                break;
            }
        }
        let need_dns = domains_needing_client_dns(&list, options.youtube_ingest_direct);
        let cache_doc = DnsCacheDoc {
            version: 1,
            updated_at: dns.updated_at.clone(),
            domains: if dns.complete { need_dns } else { Vec::new() },
            addresses: dns.addresses.clone(),
            last_known_addresses: merged_history,
            complete: dns.complete,
        };
        atomic_write_private(&dns_cache_path, &json_bytes(&cache_doc)?)
    };

    let prev_deferred_state: Option<(Vec<String>, bool)> = fs::read_to_string(&deferred_path)
        .ok()
        .and_then(|s| serde_json::from_str::<DeferredUpdateDoc>(strip_utf8_bom(&s)).ok())
        .map(|d| (d.entries, d.replace_all));

    let tx_res = execute_routing_transaction(
        backend,
        &state_dir,
        &entries,
        &effective_domain_addresses,
        options,
    );

    let (changed, manual_count) = match tx_res {
        Ok(pair) => {
            if let (Some(dns), Some(plan)) = (&dns_opt, &plan_opt) {
                write_dns_cache(dns, plan)?;
            }
            pair
        }
        Err(AppError::UpdateDeferred(reason)) => {
            if let (Some(dns), Some(plan)) = (&dns_opt, &plan_opt) {
                write_dns_cache(dns, plan)?;
            }
            let now_iso = Utc::now().to_rfc3339();
            let cur_sites = backend
                .read_routing_state()
                .map(|s| s.sites)
                .unwrap_or_default();
            let prev_m =
                load_string_list(&state_dir.join(backend.managed_filename())).unwrap_or_default();
            let merged_for_import = merge_desired_sites(
                &cur_sites,
                &prev_m,
                &entries,
                &effective_domain_addresses,
                options.replace_all,
            )
            .unwrap_or_else(|_| {
                entries
                    .iter()
                    .map(|e| (e.clone(), Vec::new()))
                    .collect::<BTreeMap<_, _>>()
            });
            let import_items: Vec<serde_json::Value> = merged_for_import
                .iter()
                .map(|(host, ips)| {
                    if ips.is_empty() {
                        serde_json::json!({ "hostname": host, "ip": "" })
                    } else {
                        serde_json::json!({ "hostname": host, "ip": ips[0], "ips": ips })
                    }
                })
                .collect();
            atomic_write_private(&deferred_import_path, &json_bytes(&import_items)?)?;

            let deferred_doc = DeferredUpdateDoc {
                version: 1,
                deferred: true,
                source: source.clone(),
                reason: reason.clone(),
                replace_all: options.replace_all,
                entry_count: entries.len(),
                entries: entries.clone(),
                domain_addresses: effective_domain_addresses.clone(),
                deferred_at: now_iso.clone(),
                checked_at: now_iso,
            };
            atomic_write_private(&deferred_path, &json_bytes(&deferred_doc)?)?;
            println!("{reason}");
            println!(
                "Проверенный список отложен: {}. VPN и последний успешный status.json сохранены.",
                deferred_path.display()
            );
            if prev_deferred_state
                .as_ref()
                .is_none_or(|(prev_e, prev_r)| prev_e != &entries || *prev_r != options.replace_all)
            {
                backend.notify_deferred(&deferred_import_path);
            }
            return Ok(());
        }
        Err(other) => return Err(other),
    };

    let effective_import_items: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            if let Some(ips) = effective_domain_addresses.get(e) {
                if !ips.is_empty() {
                    return serde_json::json!({ "hostname": e, "ip": ips[0], "ips": ips });
                }
            }
            serde_json::json!({ "hostname": e, "ip": "" })
        })
        .collect();
    atomic_write_private(&import_snapshot_path, &json_bytes(&effective_import_items)?)?;

    let mut status = IndexMap::new();
    status.insert("changed", serde_json::json!(changed));
    status.insert("source", serde_json::json!(source));
    status.insert("domain_count", serde_json::json!(list.domains.len()));
    if skipped_domains > 0 {
        status.insert("domains_skipped", serde_json::json!(skipped_domains));
    }
    status.insert("cidr_count", serde_json::json!(list.cidrs.len()));
    if let Some(ref plan) = plan_opt {
        status.insert(
            "effective_route_count",
            serde_json::json!(plan.entries.len()),
        );
        status.insert("active_routes_verified", serde_json::json!(false));
        status.insert(
            "routes_before_compaction",
            serde_json::json!(plan.input_route_count),
        );
        status.insert(
            "redundant_routes_removed",
            serde_json::json!(plan.removed_route_count),
        );
        status.insert(
            "unresolved_domain_count",
            serde_json::json!(plan.unresolved_domain_count),
        );
    }
    status.insert("local_subnets", serde_json::json!(local_subnets));
    status.insert("entry_count", serde_json::json!(entries.len()));
    status.insert("manual_entries_preserved", serde_json::json!(manual_count));
    status.insert("app_version", serde_json::json!(app_version));
    if let Some(ref dns) = dns_opt {
        let covered_domains = list
            .domains
            .iter()
            .filter(|d| list.domain_addresses.contains_key(*d) || dns.addresses.contains_key(*d))
            .count();
        status.insert("dns_resolved_count", serde_json::json!(covered_domains));
        status.insert(
            "dns_cache_hours",
            serde_json::json!(options.dns_cache_hours),
        );
    }
    status.insert(
        "youtube_ingest_direct",
        serde_json::json!(options.youtube_ingest_direct),
    );
    status.insert("updated_at", serde_json::json!(Utc::now().to_rfc3339()));

    atomic_write_private(&status_path, &json_bytes(&status)?)?;
    remove_file_if_exists(&deferred_path)?;
    remove_file_if_exists(&deferred_import_path)?;

    if changed {
        println!(
            "AmneziaVPN обновлена: {} записей, сохранено ручных записей: {manual_count}.",
            entries.len()
        );
    } else {
        println!(
            "AmneziaVPN уже содержит актуальные {} записей.",
            entries.len()
        );
    }
    Ok(())
}

pub fn run_self_test(source: Option<&str>) -> Result<()> {
    assert_qt_codec()?;

    let net = Ipv4Cidr::parse_strict("203.0.113.0/24")?;
    let host = Ipv4Cidr::parse_strict("203.0.113.100/32")?;
    if host.prefix != 32 || net.num_addresses() != 256 {
        return Err(AppError::Update("CIDR self-test failed".to_string()));
    }
    if Ipv4Cidr::parse_strict("203.0.113.100/24").is_ok() {
        return Err(AppError::Update(
            "Non-network CIDR self-test failed".to_string(),
        ));
    }

    let collapsed = collapse_cidrs([
        Ipv4Cidr::parse_strict("10.0.0.0/25")?,
        Ipv4Cidr::parse_strict("10.0.0.128/25")?,
        Ipv4Cidr::parse_strict("10.0.0.1/32")?,
    ]);
    if collapsed.len() != 1 || collapsed[0].to_string() != "10.0.0.0/24" {
        return Err(AppError::Update(
            "CIDR collapse self-test failed".to_string(),
        ));
    }

    let chain = collapse_cidrs([
        Ipv4Cidr::parse_strict("5.255.192.0/18")?,
        Ipv4Cidr::parse_strict("5.255.128.0/18")?,
        Ipv4Cidr::parse_strict("5.255.0.0/17")?,
    ]);
    if chain.len() != 1 || chain[0].to_string() != "5.255.0.0/16" {
        return Err(AppError::Update(
            "CIDR merge-chain self-test failed".to_string(),
        ));
    }

    let bounded_12 = collapse_cidrs_bounded(
        [
            Ipv4Cidr::parse_strict("5.0.0.0/12")?,
            Ipv4Cidr::parse_strict("5.16.0.0/12")?,
        ],
        MIN_PREFIXLEN,
    );
    if bounded_12.len() != 2 {
        return Err(AppError::Update(
            "Bounded CIDR collapse self-test failed".to_string(),
        ));
    }

    if Ipv4Cidr::parse_strict("10.0.0.0/12")?.is_global()
        || !Ipv4Cidr::parse_strict("5.255.0.0/16")?.is_global()
    {
        return Err(AppError::Update(
            "Global/Reserved CIDR self-test failed".to_string(),
        ));
    }

    if !is_strict_ascii_hostname("gosuslugi.ru")
        || is_strict_ascii_hostname("GosUslugi.ru")
        || is_strict_ascii_hostname("no-dot")
    {
        return Err(AppError::Update("Hostname self-test failed".to_string()));
    }

    println!("amnezia-route-sync self-test: OK");
    if let Some(src) = source {
        let text = fetch_source_text(src)?;
        let parsed = parse_import_list(&text, src, &BTreeSet::new())?;
        println!(
            "Список {src} принят: {} доменов и {} сетей IPv4",
            parsed.domains.len(),
            parsed.cidrs.len()
        );
    }
    Ok(())
}
