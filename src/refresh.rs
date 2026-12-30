use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Local;
use indexmap::IndexMap;
use serde::Serialize;

use crate::catalog::{
    self, AsnTable, PrefixMeta, RepoPaths, TIERS, external_domain_parent, is_denied_asn,
    is_public_asn, is_russian, is_shared_hosting_asn, overlaps_telegram,
};
use crate::dns::{WORKERS, resolve_many};
use crate::error::{AppError, Result};
use crate::ipv4::{Ipv4Cidr, MAX_PREFIXLEN, MIN_PREFIXLEN, is_global_ipv4};
use crate::util::{atomic_write, http_get, json_bytes, strip_utf8_bom};

pub const CYMRU_HOST: &str = "whois.cymru.com";
pub const CYMRU_PORT: u16 = 43;
pub const CYMRU_CHUNK: usize = 500;
pub const MAX_RIPESTAT_BYTES: usize = 4_194_304;
pub const RIPESTAT_WORKERS: usize = 3;
pub const MAX_CYMRU_BYTES: usize = 4_194_304;
pub const MAX_AUTO_DISCOVERED_ASN_IPS: u64 = 131_072;
pub const MAX_COMPETITOR_SUBDOMAINS: usize = 600;
pub const MAX_AUTO_ROUTES: usize = 850;

pub const COMPETITOR_SERVICE_FEEDS: &[(&str, &str, &str)] = &[
    (
        "kyoresuas-standard",
        "cidr",
        "https://github.com/kyoresuas/ru-direct/releases/download/latest/ru-standard.ipv4.txt",
    ),
    (
        "lib4u-lite",
        "amnezia",
        "https://raw.githubusercontent.com/lib4u/amnezia-tunneling-ru/main/amnezia-ip-lite.json",
    ),
    (
        "opencck-russia-all",
        "amnezia",
        "https://russia.iplist.opencck.org/?format=amnezia&data=cidr4",
    ),
    (
        "mobile-whitelist-cidr",
        "cidr",
        "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/cidrwhitelist.txt",
    ),
    (
        "pincetgore-ip-list",
        "amnezia",
        "https://github.com/pincetgore/amnezia-app-ru-list/releases/download/latest/ip-list.json",
    ),
    (
        "pvd-dog-no-vpn",
        "amnezia",
        "https://raw.githubusercontent.com/pvd-dog/russia-no-vpn-list/main/russia-no-vpn-list_by_%40pvd_dog.json",
    ),
];

pub const COMPETITOR_SUBDOMAIN_FEEDS: &[(&str, &str, &str)] = &[
    (
        "kyoresuas-domains",
        "domains",
        "https://github.com/kyoresuas/ru-direct/releases/download/latest/ru-standard.domains.txt",
    ),
    (
        "lib4u-domains",
        "amnezia",
        "https://raw.githubusercontent.com/lib4u/amnezia-tunneling-ru/main/amnezia.json",
    ),
    (
        "mobile-whitelist-domains",
        "domains",
        "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt",
    ),
    (
        "unrkn-domains",
        "domains",
        "https://raw.githubusercontent.com/UnRKN/ru-blocklist/main/ru-blocklist.txt",
    ),
];

pub const COMPETITOR_ASN_CONFIGS: &[(&str, &str, &str)] = &[
    (
        "runetfreedom-geoip",
        "runetfreedom",
        "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/main/config.json",
    ),
    (
        "kyoresuas-payments",
        "kyoresuas",
        "https://raw.githubusercontent.com/kyoresuas/ru-direct/main/config/services/payments.json",
    ),
    (
        "kyoresuas-yandex",
        "kyoresuas",
        "https://raw.githubusercontent.com/kyoresuas/ru-direct/main/config/services/yandex.json",
    ),
    (
        "kyoresuas-government",
        "kyoresuas",
        "https://raw.githubusercontent.com/kyoresuas/ru-direct/main/config/services/government.json",
    ),
    (
        "kyoresuas-social",
        "kyoresuas",
        "https://raw.githubusercontent.com/kyoresuas/ru-direct/main/config/services/social.json",
    ),
    (
        "kyoresuas-marketplaces",
        "kyoresuas",
        "https://raw.githubusercontent.com/kyoresuas/ru-direct/main/config/services/marketplaces.json",
    ),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CymruRecord {
    pub asn: u32,
    pub prefix: String,
    pub country: String,
    pub as_name: String,
}

pub fn resolve_all(domains: &[String], workers: usize) -> BTreeMap<String, Vec<String>> {
    let result: Mutex<HashMap<String, BTreeSet<Ipv4Addr>>> = Mutex::new(
        domains
            .iter()
            .map(|d| (d.clone(), BTreeSet::new()))
            .collect(),
    );
    let next_idx = AtomicUsize::new(0);
    let pool_size = workers.max(1).min(domains.len().max(1));

    thread::scope(|scope| {
        for _ in 0..pool_size {
            let domains_ref = domains;
            let next_ref = &next_idx;
            let result_ref = &result;
            scope.spawn(move || {
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(host) = domains_ref.get(idx) else {
                        break;
                    };
                    if let Ok(addrs) = (host.as_str(), 443u16).to_socket_addrs() {
                        let mut found = Vec::new();
                        for sock in addrs {
                            if let IpAddr::V4(v4) = sock.ip() {
                                if is_global_ipv4(v4) {
                                    found.push(v4);
                                }
                            }
                        }
                        if !found.is_empty() {
                            if let Ok(mut map) = result_ref.lock() {
                                if let Some(set) = map.get_mut(host) {
                                    set.extend(found);
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    let mut map = result.into_inner().unwrap_or_default();
    if !domains.is_empty() {
        match resolve_many(domains, WORKERS) {
            Ok(multi) => {
                for (host, ans) in multi {
                    if let Some(set) = map.get_mut(&host) {
                        for ip_str in ans.addresses {
                            if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                                if is_global_ipv4(ip) {
                                    set.insert(ip);
                                }
                            }
                        }
                    }
                }
            }
            Err(err) => {
                eprintln!("ПРЕДУПРЕЖДЕНИЕ: дополнительный DoH/DoT-резолв пропущен ({err})");
            }
        }
    }

    map.into_iter()
        .map(|(host, set)| (host, set.into_iter().map(|ip| ip.to_string()).collect()))
        .collect()
}

pub fn cymru_lookup(addresses: &BTreeSet<String>) -> Result<HashMap<String, CymruRecord>> {
    let unique: Vec<&String> = addresses.iter().collect();
    let mut mapping: HashMap<String, CymruRecord> = HashMap::new();

    for chunk in unique.chunks(CYMRU_CHUNK) {
        let mut query = String::from("begin\nverbose\n");
        for ip in chunk {
            query.push_str(ip);
            query.push('\n');
        }
        query.push_str("end\n");

        let chunk_set: HashSet<&str> = chunk.iter().map(|s| s.as_str()).collect();
        let addr_iter = (CYMRU_HOST, CYMRU_PORT)
            .to_socket_addrs()
            .map_err(|e| AppError::Refresh(format!("Team Cymru недоступен: {e}")))?;
        let mut connected: Option<TcpStream> = None;
        let mut last_err = None;
        for addr in addr_iter {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(45)) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = connected.ok_or_else(|| {
            AppError::Refresh(format!(
                "Team Cymru недоступен: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "нет адресов".to_string())
            ))
        })?;

        let deadline = Instant::now() + Duration::from_secs(60);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        stream
            .write_all(query.as_bytes())
            .map_err(|e| AppError::Refresh(format!("Team Cymru недоступен: {e}")))?;

        let mut buffer = Vec::new();
        let mut piece = [0u8; 65_536];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(AppError::Refresh(
                    "Team Cymru: превышен общий таймаут ответа".to_string(),
                ));
            }
            let remaining = (deadline - now).min(Duration::from_secs(45));
            let _ = stream.set_read_timeout(Some(remaining));
            let n = stream
                .read(&mut piece)
                .map_err(|e| AppError::Refresh(format!("Team Cymru недоступен: {e}")))?;
            if n == 0 {
                break;
            }
            buffer.extend_from_slice(&piece[..n]);
            if buffer.len() > MAX_CYMRU_BYTES {
                return Err(AppError::Refresh(
                    "Team Cymru: ответ превышает лимит размера".to_string(),
                ));
            }
        }

        let text = String::from_utf8_lossy(&buffer);
        for line in text.lines() {
            if !line.contains('|') || line.to_ascii_lowercase().starts_with("bulk mode") {
                continue;
            }
            let fields: Vec<&str> = line.split('|').map(str::trim).collect();
            if fields.len() < 7
                || fields[0].is_empty()
                || !fields[0].bytes().all(|b| b.is_ascii_digit())
            {
                continue;
            }
            let Ok(asn) = fields[0].parse::<u32>() else {
                continue;
            };
            let (address, prefix, country, as_name) = (fields[1], fields[2], fields[3], fields[6]);
            if asn == 0 || !chunk_set.contains(address) || prefix.is_empty() || prefix == "NA" {
                continue;
            }
            let Ok(network) = Ipv4Cidr::parse_strict(prefix) else {
                continue;
            };
            let Ok(ip) = address.parse::<Ipv4Addr>() else {
                continue;
            };
            if !network.contains_addr(ip) {
                continue;
            }
            let replace = match mapping.get(address) {
                None => true,
                Some(prev) => Ipv4Cidr::parse_strict(&prev.prefix)
                    .map(|p| network.prefix > p.prefix)
                    .unwrap_or(true),
            };
            if replace {
                mapping.insert(
                    address.to_string(),
                    CymruRecord {
                        asn,
                        prefix: network.to_string(),
                        country: country.to_string(),
                        as_name: as_name.to_string(),
                    },
                );
            }
        }
    }

    Ok(mapping)
}

pub fn announced_prefixes(asn: u32) -> Result<Vec<String>> {
    let url = format!("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}");
    let payload =
        http_get(&url, MAX_RIPESTAT_BYTES, 40).map_err(|e| AppError::Refresh(e.to_string()))?;
    let doc: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|_| AppError::Refresh(format!("ответ {url} не является JSON")))?;
    let Some(entries) = doc
        .get("data")
        .and_then(|d| d.get("prefixes"))
        .and_then(|p| p.as_array())
    else {
        return Err(AppError::Refresh(format!(
            "RIPEstat вернул неожиданный ответ для AS{asn}"
        )));
    };
    let mut prefixes = BTreeSet::new();
    for entry in entries {
        let Some(val) = entry.get("prefix").and_then(|v| v.as_str()) else {
            continue;
        };
        if val.contains(':') {
            continue;
        }
        let Ok(net) = Ipv4Cidr::parse_loose(val) else {
            continue;
        };
        if (MIN_PREFIXLEN..=MAX_PREFIXLEN).contains(&net.prefix) && net.is_global() {
            prefixes.insert(net.to_string());
        }
    }
    Ok(prefixes.into_iter().collect())
}

pub fn load_external_prefixes(path: &Path) -> Result<IndexMap<String, PrefixMeta>> {
    if !path.exists() {
        return Ok(IndexMap::new());
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let raw = fs::read_to_string(path)
        .map_err(|e| AppError::Refresh(format!("{name}: не читается ({e})")))?;
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))
        .map_err(|e| AppError::Refresh(format!("{name}: не читается ({e})")))?;
    let Some(obj) = doc.as_object() else {
        return Err(AppError::Refresh(format!(
            "{name}: ожидается объект с version=1"
        )));
    };
    if obj.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err(AppError::Refresh(format!(
            "{name}: ожидается объект с version=1"
        )));
    }
    let Some(entries) = obj.get("prefixes").and_then(|v| v.as_object()) else {
        return Err(AppError::Refresh(format!("{name}: нет объекта prefixes")));
    };
    let mut result = IndexMap::new();
    for (val, meta_val) in entries {
        let net = Ipv4Cidr::parse_strict(val)
            .map_err(|_| AppError::Refresh(format!("{name}: некорректный CIDR {val}")))?;
        let meta: PrefixMeta = serde_json::from_value(meta_val.clone())
            .map_err(|e| AppError::Refresh(format!("{name}: {val} — {e}")))?;
        let Some(asn) = meta.asn else {
            return Err(AppError::Refresh(format!(
                "{name}: {val} — недопустимый ASN None"
            )));
        };
        if is_denied_asn(asn) {
            return Err(AppError::Refresh(format!(
                "{name}: {val} — недопустимый ASN {asn}"
            )));
        }
        if !(MIN_PREFIXLEN..=MAX_PREFIXLEN).contains(&net.prefix) || !net.is_global() {
            return Err(AppError::Refresh(format!(
                "{name}: {val} вне допустимого диапазона"
            )));
        }
        if !is_russian(asn, &meta.cc, &meta.as_name) {
            return Err(AppError::Refresh(format!(
                "{name}: {val} не российская сеть"
            )));
        }
        result.insert(net.to_string(), meta);
    }
    Ok(result)
}

pub fn reviewed_ru_prefix(value: &str, asn: u32, table: &AsnTable) -> bool {
    let Ok(net) = Ipv4Cidr::parse_strict(value) else {
        return false;
    };
    let rows = table.covering_rows(net);
    !rows.is_empty()
        && rows
            .iter()
            .all(|r| r.asn == asn && is_russian(r.asn, &r.country, &r.as_name))
}

fn extract_feed_networks(text: &str, kind: &str) -> Vec<Ipv4Cidr> {
    let mut candidates: Vec<String> = Vec::new();
    if kind == "amnezia" {
        if let Ok(serde_json::Value::Array(arr)) = serde_json::from_str(strip_utf8_bom(text)) {
            for item in arr {
                if let Some(host) = item.get("hostname").and_then(|v| v.as_str()) {
                    if host.contains('/') || host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                        candidates.push(host.to_string());
                    }
                }
            }
        }
    } else {
        for line in strip_utf8_bom(text).lines() {
            let val = line.split('#').next().unwrap_or("").trim();
            if !val.is_empty() {
                candidates.push(val.to_string());
            }
        }
    }
    let mut networks = Vec::new();
    for raw in candidates {
        let Ok(net) = Ipv4Cidr::parse_loose(&raw) else {
            continue;
        };
        if net.is_global() && (MIN_PREFIXLEN..=32).contains(&net.prefix) && !overlaps_telegram(net)
        {
            networks.push(net);
        }
    }
    networks
}

pub fn harvest_competitor_subdomains<F>(
    trusted_domains: &[String],
    feeds: &[(&str, &str, &str)],
    mut fetch_fn: F,
) -> BTreeMap<String, String>
where
    F: FnMut(&str, usize, u64) -> Result<Vec<u8>>,
{
    let trusted: BTreeSet<String> = trusted_domains.iter().cloned().collect();
    if trusted.is_empty() {
        return BTreeMap::new();
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut parents: HashMap<String, String> = HashMap::new();

    for &(feed_id, kind, url) in feeds {
        let payload = match fetch_fn(url, MAX_RIPESTAT_BYTES * 2, 45) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("ПРЕДУПРЕЖДЕНИЕ: лента поддоменов {feed_id} пропущена ({err})");
                continue;
            }
        };
        let text = String::from_utf8_lossy(&payload);
        let candidates: Vec<String> = if kind == "amnezia" {
            match serde_json::from_str::<serde_json::Value>(strip_utf8_bom(&text)) {
                Ok(serde_json::Value::Array(arr)) => arr
                    .into_iter()
                    .filter_map(|item| {
                        item.get("hostname")
                            .and_then(|v| v.as_str())
                            .map(String::from)
                    })
                    .collect(),
                _ => Vec::new(),
            }
        } else {
            strip_utf8_bom(&text).lines().map(String::from).collect()
        };

        let mut matched = 0usize;
        for raw in candidates {
            let mut val = raw.split('#').next().unwrap_or("").trim();
            for prefix in ["domain:", "full:", "*."] {
                if let Some(rest) = val.strip_prefix(prefix) {
                    val = rest;
                }
            }
            if val.is_empty() || val.contains('/') {
                continue;
            }
            let Ok(domain) = catalog::normalize_hostname(val, feed_id) else {
                continue;
            };
            let Some(parent) = external_domain_parent(&domain, &trusted) else {
                continue;
            };
            parents.insert(domain.clone(), parent);
            *counts.entry(domain).or_insert(0) += 1;
            matched += 1;
        }
        println!("лента поддоменов {feed_id}: найдено {matched} поддоменов наших сервисов");
    }

    let mut ranked: Vec<String> = parents.keys().cloned().collect();
    ranked.sort_by(|a, b| counts[b].cmp(&counts[a]).then_with(|| a.cmp(b)));
    ranked.truncate(MAX_COMPETITOR_SUBDOMAINS);
    ranked
        .into_iter()
        .map(|d| {
            let p = parents.remove(&d).unwrap();
            (d, p)
        })
        .collect()
}

pub fn discover_competitor_asns<F, A>(
    expand: &BTreeMap<u32, String>,
    table: &AsnTable,
    configs: &[(&str, &str, &str)],
    mut fetch_fn: F,
    mut announced_fn: A,
) -> BTreeMap<u32, String>
where
    F: FnMut(&str, usize, u64) -> Result<Vec<u8>>,
    A: FnMut(u32) -> Result<Vec<String>>,
{
    if !expand.keys().any(|&asn| is_public_asn(asn)) {
        return BTreeMap::new();
    }
    let mut candidates: BTreeMap<u32, String> = BTreeMap::new();
    for &(cfg_id, kind, url) in configs {
        let payload = match fetch_fn(url, MAX_RIPESTAT_BYTES, 40) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("ПРЕДУПРЕЖДЕНИЕ: конфиг ASN {cfg_id} пропущен ({err})");
                continue;
            }
        };
        let text = String::from_utf8_lossy(&payload);
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(strip_utf8_bom(&text)) else {
            continue;
        };
        if kind == "runetfreedom" {
            if let Some(inputs) = doc.get("input").and_then(|v| v.as_array()) {
                for item in inputs {
                    let Some(wanted) = item
                        .get("args")
                        .and_then(|a| a.get("wantedList"))
                        .and_then(|w| w.as_object())
                    else {
                        continue;
                    };
                    for group_name in ["ddos-guard", "yandex"] {
                        if let Some(arr) = wanted.get(group_name).and_then(|v| v.as_array()) {
                            for raw_asn in arr {
                                let text_val = raw_asn
                                    .as_str()
                                    .map(String::from)
                                    .or_else(|| raw_asn.as_u64().map(|n| n.to_string()))
                                    .unwrap_or_default();
                                let digits = text_val
                                    .to_ascii_uppercase()
                                    .trim_start_matches("AS")
                                    .to_string();
                                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                                {
                                    if let Ok(asn) = digits.parse::<u32>() {
                                        candidates.entry(asn).or_insert_with(|| {
                                            format!("{group_name} (автосбор {cfg_id})")
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if kind == "kyoresuas" {
            if let Some(services) = doc.get("services").and_then(|v| v.as_array()) {
                for svc in services {
                    let svc_name = svc
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or(cfg_id)
                        .trim();
                    if let Some(asns) = svc.get("asns").and_then(|v| v.as_array()) {
                        for asn_item in asns {
                            if let Some(asn) = asn_item
                                .get("asn")
                                .and_then(|v| v.as_u64())
                                .and_then(|n| u32::try_from(n).ok())
                            {
                                let label = asn_item
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or(svc_name)
                                    .trim();
                                candidates
                                    .entry(asn)
                                    .or_insert_with(|| format!("{label} (автосбор)"));
                            }
                        }
                    }
                }
            }
        }
    }

    let mut accepted = BTreeMap::new();
    for (asn, label) in candidates {
        if expand.contains_key(&asn)
            || is_denied_asn(asn)
            || is_shared_hosting_asn(asn)
            || !is_public_asn(asn)
        {
            continue;
        }
        let announced_ips = table.announced.get(&asn).copied().unwrap_or(0);
        if announced_ips == 0 || announced_ips > MAX_AUTO_DISCOVERED_ASN_IPS {
            continue;
        }
        let Ok(prefs) = announced_fn(asn) else {
            continue;
        };
        if prefs.is_empty() {
            continue;
        }
        let all_valid = prefs.iter().all(|p| {
            reviewed_ru_prefix(p, asn, table)
                && Ipv4Cidr::parse_strict(p).is_ok_and(|net| !overlaps_telegram(net))
        });
        if all_valid {
            println!(
                "автооткрыт новый сервисный AS{asn} ({label}): {} префиксов",
                prefs.len()
            );
            accepted.insert(asn, label);
        }
    }
    accepted
}

pub fn harvest_competitor_prefixes<F>(
    expand: &BTreeMap<u32, String>,
    table: &AsnTable,
    feeds: &[(&str, &str, &str)],
    mut fetch_fn: F,
) -> BTreeMap<String, u32>
where
    F: FnMut(&str, usize, u64) -> Result<Vec<u8>>,
{
    if !expand.keys().any(|&asn| is_public_asn(asn)) {
        return BTreeMap::new();
    }
    let mut discovered = BTreeMap::new();
    for &(feed_id, kind, url) in feeds {
        let payload = match fetch_fn(url, MAX_RIPESTAT_BYTES, 45) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("ПРЕДУПРЕЖДЕНИЕ: лента {feed_id} пропущена ({err})");
                continue;
            }
        };
        let text = String::from_utf8_lossy(&payload);
        let networks = extract_feed_networks(&text, kind);
        let mut matched = 0usize;
        for net in &networks {
            let rows = table.covering_rows(*net);
            if rows.is_empty() {
                continue;
            }
            let first_asn = rows[0].asn;
            if rows.iter().any(|r| r.asn != first_asn) {
                continue;
            }
            if !expand.contains_key(&first_asn) || is_denied_asn(first_asn) {
                continue;
            }
            let prefix_str = net.to_string();
            if !reviewed_ru_prefix(&prefix_str, first_asn, table) {
                continue;
            }
            discovered.insert(prefix_str, first_asn);
            matched += 1;
        }
        println!(
            "лента {feed_id}: проверено {} сетей, совпало с нашими ASN: {matched}",
            networks.len()
        );
    }
    discovered
}

pub fn enforce_route_budget(
    prefixes: &IndexMap<String, PrefixMeta>,
    manual_cidrs: &[String],
    max_routes: usize,
) -> Result<(IndexMap<String, PrefixMeta>, usize)> {
    let mut base_nets: Vec<Ipv4Cidr> = Vec::with_capacity(manual_cidrs.len() + prefixes.len());
    for c in manual_cidrs {
        base_nets.push(Ipv4Cidr::parse_strict(c)?);
    }
    let mut kept: IndexMap<String, PrefixMeta> = IndexMap::new();
    let mut other_items: Vec<(&String, &PrefixMeta)> = Vec::new();

    for (k, v) in prefixes {
        if v.source == "asn" {
            base_nets.push(Ipv4Cidr::parse_strict(k)?);
            kept.insert(k.clone(), v.clone());
        } else {
            other_items.push((k, v));
        }
    }

    let mut covered = crate::ipv4::collapse_cidrs_bounded(base_nets, MIN_PREFIXLEN);
    if covered.len() > max_routes {
        return Err(AppError::Refresh(format!(
            "обязательные базовые и ASN-маршруты ({}) уже превышают бюджет {max_routes}",
            covered.len()
        )));
    }

    let mut trimmed = 0usize;
    for (key, meta) in other_items {
        let net = Ipv4Cidr::parse_strict(key)?;
        let (lo, hi) = (net.start(), net.end());
        if covered.iter().any(|n| n.start() <= lo && hi <= n.end()) {
            kept.insert(key.clone(), meta.clone());
            continue;
        }
        let mut next = covered.clone();
        next.push(net);
        let next_collapsed = crate::ipv4::collapse_cidrs_bounded(next, MIN_PREFIXLEN);
        if next_collapsed.len() <= max_routes {
            kept.insert(key.clone(), meta.clone());
            covered = next_collapsed;
        } else {
            trimmed += 1;
        }
    }

    Ok((kept, trimmed))
}

#[derive(Debug, Clone)]
pub struct RefreshOptions {
    pub root: PathBuf,
    pub output: Option<PathBuf>,
    pub external: Option<PathBuf>,
    pub no_expand: bool,
    pub no_competitors: bool,
    pub with_external: bool,
    pub asn_table: Option<PathBuf>,
    pub dry_run: bool,
}

pub fn run_refresh_prefixes(options: &RefreshOptions) -> Result<()> {
    let paths = RepoPaths::from_root(&options.root);
    let output = options
        .output
        .clone()
        .unwrap_or_else(|| paths.prefixes_file.clone());
    let external_path = options
        .external
        .clone()
        .unwrap_or_else(|| paths.external_file.clone());

    let previous_prefixes = catalog::load_prefixes(&output).unwrap_or_default();
    let services = catalog::load_catalog(&paths.services_dir)?;
    let base_domains = catalog::catalog_domains(&services, &TIERS);
    let external_domains = if options.with_external {
        catalog::load_external_domains(&services, &external_path)?
    } else {
        BTreeMap::new()
    };

    let mut owners = catalog::domain_owner(&services);
    let mut expand = if options.no_expand {
        BTreeMap::new()
    } else {
        catalog::load_asn_expand(&paths.asn_expand_file)?
    };
    let has_public_expand = expand.keys().any(|&asn| is_public_asn(asn));

    let competitor_subdomains = if has_public_expand && !options.no_competitors {
        let harvested =
            harvest_competitor_subdomains(&base_domains, COMPETITOR_SUBDOMAIN_FEEDS, http_get);
        for (sub, parent) in &harvested {
            if !owners.contains_key(sub) {
                if let Some(parent_owners) = owners.get(parent).cloned() {
                    owners.insert(sub.clone(), parent_owners);
                }
            }
        }
        harvested
    } else {
        BTreeMap::new()
    };

    let mut domain_set: BTreeSet<String> = base_domains.iter().cloned().collect();
    for d in external_domains.keys() {
        domain_set.insert(d.clone());
    }
    for d in competitor_subdomains.keys() {
        domain_set.insert(d.clone());
    }
    let domains: Vec<String> = domain_set.into_iter().collect();

    println!(
        "каталог: {} сервисов, {} доменов{}",
        services.len(),
        base_domains.len(),
        if competitor_subdomains.is_empty() {
            String::new()
        } else {
            format!(
                " (+{} поддоменов у конкурентов)",
                competitor_subdomains.len()
            )
        }
    );

    let answers = resolve_all(&domains, 48);
    let resolved: BTreeMap<String, Vec<String>> = answers
        .iter()
        .filter(|(_, ips)| !ips.is_empty())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let base_resolved = base_domains
        .iter()
        .filter(|d| answers.get(*d).is_some_and(|v| !v.is_empty()))
        .count();
    let unique_addresses: BTreeSet<String> = resolved
        .values()
        .flat_map(|ips| ips.iter().cloned())
        .collect();
    println!(
        "резолв: {}/{} доменов, {} уникальных IP",
        resolved.len(),
        domains.len(),
        unique_addresses.len()
    );
    if !base_domains.is_empty() && (base_resolved as f64) < (base_domains.len() as f64) * 0.5 {
        return Err(AppError::Refresh(
            "резолвится меньше половины каталога — сеть или DNS сломаны".to_string(),
        ));
    }

    let cymru = cymru_lookup(&unique_addresses)?;
    println!("Cymru: {} IP сопоставлены с BGP-префиксами", cymru.len());
    if !unique_addresses.is_empty() && (cymru.len() as f64) < (unique_addresses.len() as f64) * 0.8
    {
        return Err(AppError::Refresh(
            "Team Cymru сопоставил меньше 80% IP — неполный снапшот не публикуется".to_string(),
        ));
    }

    let table_url = catalog::asn_table_url(&paths.sources_file)?;
    let table = catalog::load_asn_table(&table_url, options.asn_table.as_deref())?;

    let mut new_asns_added = 0usize;
    if has_public_expand && !options.no_competitors {
        let new_asns = discover_competitor_asns(
            &expand,
            &table,
            COMPETITOR_ASN_CONFIGS,
            http_get,
            announced_prefixes,
        );
        if !new_asns.is_empty() {
            new_asns_added = new_asns.len();
            expand.extend(new_asns);
        }
    }

    let mut prefixes: IndexMap<String, PrefixMeta> = IndexMap::new();
    let mut dropped: BTreeMap<String, String> = BTreeMap::new();

    for (domain, ips) in &resolved {
        for address in ips {
            let Some(rec) = cymru.get(address) else {
                continue;
            };
            let Ok(mut network) = Ipv4Cidr::parse_loose(&rec.prefix) else {
                continue;
            };
            if is_denied_asn(rec.asn) {
                dropped.insert(
                    rec.prefix.clone(),
                    format!("AS{} {} — глобальный CDN", rec.asn, rec.as_name),
                );
                continue;
            }
            if !is_russian(rec.asn, &rec.country, &rec.as_name) {
                dropped.insert(
                    rec.prefix.clone(),
                    format!("AS{} {} — страна {}", rec.asn, rec.as_name, rec.country),
                );
                continue;
            }
            if !expand.contains_key(&rec.asn) {
                let Ok(host_net) = Ipv4Cidr::parse_strict(&format!("{address}/32")) else {
                    continue;
                };
                network = host_net;
            }
            if !network.is_global() || !(MIN_PREFIXLEN..=32).contains(&network.prefix) {
                dropped.insert(
                    rec.prefix.clone(),
                    format!("префикс /{} вне допустимого диапазона", network.prefix),
                );
                continue;
            }
            if overlaps_telegram(network) {
                dropped.insert(
                    network.to_string(),
                    "пересечение с подсетью Telegram".to_string(),
                );
                continue;
            }
            let net_str = network.to_string();
            if !reviewed_ru_prefix(&net_str, rec.asn, &table) {
                dropped.insert(
                    rec.prefix.clone(),
                    "весь диапазон не подтверждён как RU у этого ASN".to_string(),
                );
                continue;
            }
            let is_ext = external_domains.contains_key(domain);
            let entry = prefixes.entry(net_str).or_insert_with(|| PrefixMeta {
                asn: Some(rec.asn),
                as_name: rec.as_name.clone(),
                cc: "RU".to_string(),
                services: Vec::new(),
                source: if is_ext { "external" } else { "dns" }.to_string(),
                sources: Vec::new(),
            });
            if !is_ext && entry.source == "external" {
                entry.source = "dns".to_string();
                entry.sources.clear();
            }
            if let Some(ext_meta) = external_domains.get(domain) {
                if entry.source == "external" {
                    let mut merged: BTreeSet<String> = entry.sources.iter().cloned().collect();
                    merged.extend(ext_meta.sources.iter().cloned());
                    entry.sources = merged.into_iter().collect();
                }
            }
            if let Some(svc_ids) = owners.get(domain) {
                for svc_id in svc_ids {
                    if !entry.services.contains(svc_id) {
                        entry.services.push(svc_id.clone());
                    }
                }
            }
        }
    }

    // Parallel RIPEstat queries across RIPESTAT_WORKERS
    let expand_keys: Vec<u32> = expand.keys().copied().collect();
    let announced_results: Mutex<HashMap<u32, std::result::Result<Vec<String>, String>>> =
        Mutex::new(HashMap::new());
    let next_asn = AtomicUsize::new(0);
    if !expand_keys.is_empty() {
        let workers = RIPESTAT_WORKERS.min(expand_keys.len());
        thread::scope(|scope| {
            for _ in 0..workers {
                let keys_ref = &expand_keys;
                let next_ref = &next_asn;
                let res_ref = &announced_results;
                scope.spawn(move || {
                    loop {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(&asn) = keys_ref.get(idx) else {
                            break;
                        };
                        let outcome = announced_prefixes(asn).map_err(|e| e.to_string());
                        if let Ok(mut guard) = res_ref.lock() {
                            guard.insert(asn, outcome);
                        }
                    }
                });
            }
        });
    }
    let announced_map = announced_results.into_inner().unwrap_or_default();

    let mut ripestat_failures = 0usize;
    let max_ripestat_failures = 2usize.max(expand.len() / 4);
    for (&asn, reason) in &expand {
        let (values, err_msg) = match announced_map.get(&asn) {
            Some(Ok(v)) => (v.clone(), None),
            Some(Err(e)) => (Vec::new(), Some(e.clone())),
            None => (Vec::new(), Some("нет ответа".to_string())),
        };
        let final_values = if values.is_empty() {
            let prev_values: Vec<String> = previous_prefixes
                .iter()
                .filter(|(prev_p, meta)| {
                    meta.asn == Some(asn)
                        && meta.source == "asn"
                        && reviewed_ru_prefix(prev_p, asn, &table)
                })
                .map(|(k, _)| k.clone())
                .collect();
            ripestat_failures += 1;
            if !prev_values.is_empty() && ripestat_failures <= max_ripestat_failures {
                eprintln!(
                    "ПРЕДУПРЕЖДЕНИЕ: RIPEstat не отдал AS{asn} ({}), сохранены {} префиксов из прошлого снимка",
                    err_msg.as_deref().unwrap_or("пусто"),
                    prev_values.len()
                );
                prev_values
            } else {
                return Err(AppError::Refresh(err_msg.unwrap_or_else(|| {
                    format!("RIPEstat: у AS{asn} нет допустимых IPv4-префиксов")
                })));
            }
        } else {
            println!(
                "AS{asn} ({reason}): {} анонсируемых префиксов",
                values.len()
            );
            values
        };

        for val in final_values {
            let Ok(net) = Ipv4Cidr::parse_strict(&val) else {
                continue;
            };
            if overlaps_telegram(net) {
                dropped.insert(val, "пересечение с подсетью Telegram".to_string());
                continue;
            }
            if !reviewed_ru_prefix(&val, asn, &table) {
                dropped.insert(
                    val,
                    "ASN: зарубежный, смешанный или неизвестный диапазон".to_string(),
                );
                continue;
            }
            let entry = prefixes.entry(val).or_insert_with(|| PrefixMeta {
                asn: Some(asn),
                as_name: reason.clone(),
                cc: "RU".to_string(),
                services: Vec::new(),
                source: "asn".to_string(),
                sources: Vec::new(),
            });
            entry.asn = Some(asn);
            entry.source = "asn".to_string();
            entry.sources.clear();
        }
    }

    if !expand.is_empty() && !options.no_competitors {
        let harvested =
            harvest_competitor_prefixes(&expand, &table, COMPETITOR_SERVICE_FEEDS, http_get);
        let mut harvested_new = 0usize;
        let mut sorted_harvest: Vec<(Ipv4Cidr, String, u32)> = harvested
            .into_iter()
            .filter_map(|(s, asn)| Ipv4Cidr::parse_strict(&s).ok().map(|c| (c, s, asn)))
            .collect();
        sorted_harvest.sort_by_key(|(c, _, _)| *c);
        let total_harvested = sorted_harvest.len();
        for (_, val, asn) in sorted_harvest {
            if !prefixes.contains_key(&val) {
                harvested_new += 1;
            }
            let entry = prefixes.entry(val).or_insert_with(|| PrefixMeta {
                asn: Some(asn),
                as_name: expand.get(&asn).cloned().unwrap_or_default(),
                cc: "RU".to_string(),
                services: Vec::new(),
                source: "asn".to_string(),
                sources: Vec::new(),
            });
            entry.asn = Some(asn);
            entry.source = "asn".to_string();
            entry.sources.clear();
        }
        if total_harvested > 0 {
            println!(
                "ленты конкурентов: подтверждено {total_harvested} префиксов наших ASN (новых {harvested_new})"
            );
        }
    }

    // Аддитивное сохранение вчерашних /32 из DNS ротации
    let active_service_ids: HashSet<&str> = services.iter().map(|s| s.id.as_str()).collect();
    let mut retained_dns = 0usize;
    for (prev_prefix, meta) in &previous_prefixes {
        if prefixes.contains_key(prev_prefix) || meta.source != "dns" {
            continue;
        }
        let Ok(net) = Ipv4Cidr::parse_strict(prev_prefix) else {
            continue;
        };
        let Some(asn) = meta.asn else {
            continue;
        };
        if net.prefix == 32
            && !is_denied_asn(asn)
            && !overlaps_telegram(net)
            && reviewed_ru_prefix(prev_prefix, asn, &table)
        {
            let mut copy = meta.clone();
            if !copy.services.is_empty() {
                copy.services
                    .retain(|id| active_service_ids.contains(id.as_str()));
                if copy.services.is_empty() {
                    continue;
                }
            }
            copy.cc = "RU".to_string();
            prefixes.insert(prev_prefix.clone(), copy);
            retained_dns += 1;
        }
    }
    if retained_dns > 0 {
        println!("аддитивно сохранено прошлых /32 из ротации DNS: {retained_dns}");
    }

    let manual_cidrs: Vec<String> = services
        .iter()
        .flat_map(|s| s.cidrs.iter().cloned())
        .collect();
    let (mut prefixes, trimmed_routes) =
        enforce_route_budget(&prefixes, &manual_cidrs, MAX_AUTO_ROUTES)?;
    if trimmed_routes > 0 {
        println!(
            "потолок маршрутов ({MAX_AUTO_ROUTES}): отсечено старых /32 сверх бюджета: {trimmed_routes}"
        );
    }

    let external = if options.with_external {
        load_external_prefixes(&external_path)?
    } else {
        IndexMap::new()
    };
    let mut added_ext = 0usize;
    for (val, meta) in &external {
        if prefixes.contains_key(val) {
            continue;
        }
        prefixes.insert(
            val.clone(),
            PrefixMeta {
                asn: meta.asn,
                as_name: meta.as_name.clone(),
                cc: if meta.cc.is_empty() {
                    "RU".to_string()
                } else {
                    meta.cc.clone()
                },
                services: Vec::new(),
                source: "external".to_string(),
                sources: meta.sources.clone(),
            },
        );
        added_ext += 1;
    }
    if !external.is_empty() {
        println!(
            "внешние списки: {} проверенных сетей, новых {added_ext}",
            external.len()
        );
    }

    // Sort prefixes by IPv4 network order and sort services inside each entry
    let mut ordered_entries: Vec<(Ipv4Cidr, String, PrefixMeta)> = prefixes
        .into_iter()
        .map(|(k, mut v)| {
            v.services.sort();
            v.services.dedup();
            let net = Ipv4Cidr::parse_strict(&k).expect("validated prefix");
            (net, k, v)
        })
        .collect();
    ordered_entries.sort_by_key(|(net, _, _)| *net);

    let mut sorted_prefixes = IndexMap::with_capacity(ordered_entries.len());
    for (_, k, v) in ordered_entries {
        sorted_prefixes.insert(k, v);
    }

    if options.dry_run {
        println!(
            "dry-run: {} префиксов, отброшено {}",
            sorted_prefixes.len(),
            dropped.len()
        );
        return Ok(());
    }

    #[derive(Serialize)]
    struct PrefixesDoc {
        version: u32,
        updated: String,
        source: String,
        prefix_count: usize,
        external_count: usize,
        external_domains: usize,
        resolved_domains: usize,
        catalog_domains: usize,
        prefixes: IndexMap<String, PrefixMeta>,
    }

    let doc = PrefixesDoc {
        version: 1,
        updated: Local::now().format("%Y-%m-%d").to_string(),
        source: format!(
            "Team Cymru bulk whois + RIPEstat announced-prefixes{}",
            if external.is_empty() {
                ""
            } else {
                " + внешние списки"
            }
        ),
        prefix_count: sorted_prefixes.len(),
        external_count: external.len(),
        external_domains: external_domains.len(),
        resolved_domains: resolved.len(),
        catalog_domains: domains.len(),
        prefixes: sorted_prefixes,
    };

    if new_asns_added > 0 {
        catalog::save_asn_expand(&expand, &paths.asn_expand_file)?;
        println!(
            "обновлён {}: добавлено {new_asns_added} новых сервисных ASN",
            paths.asn_expand_file.display()
        );
    }
    atomic_write(&output, &json_bytes(&doc)?)?;
    println!("записан {}", output.display());
    Ok(())
}
