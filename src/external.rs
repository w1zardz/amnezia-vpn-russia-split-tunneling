use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use chrono::Local;
use indexmap::IndexMap;
use regex::Regex;
use serde::Serialize;

use crate::catalog::{
    self, AsnRow, AsnTable, ExternalDomainMeta, ExternalRootMeta, MAX_EXTERNAL_DOMAINS,
    MAX_EXTERNAL_ROOTS, PrefixMeta, RepoPaths, TIERS, external_domain_parent, has_local_suffix,
    is_denied_asn, is_russian,
};
use crate::dns::{DnsAnswer, DnsStatus, WORKERS, resolve_many};
use crate::error::{AppError, Result};
use crate::ipv4::{Ipv4Cidr, MAX_PREFIXLEN, MIN_PREFIXLEN, NetworkIndex};
use crate::resolve::{ACCEPT as ADDR_ACCEPT, MIN_RESOLVED_SHARE, REASON_ORDER, address_verdict};
use crate::util::{atomic_write, http_get, json_bytes, strip_utf8_bom};

pub const MAX_SOURCE_BYTES: usize = 8_388_608;
pub const DOWNLOAD_WORKERS: usize = 4;
pub const KINDS: &[&str] = &["cidr", "domains", "amnezia", "v2fly", "routebat"];
pub const MULTI_FILE_KINDS: &[&str] = &["v2fly", "routebat"];
pub const V2FLY_MAX_FILES: usize = 200;
pub const ROUTEBAT_MAX_FILES: usize = 200;
pub const DEFAULT_LIMIT: usize = 1_000;
pub const REPORT_ASN_LIMIT: usize = 40;
pub const REPORT_DOMAIN_LIMIT: usize = 200;
pub const MAX_ASN_ADDRESSES: u64 = 262_144;
pub const WIDEN_FLOOR: u8 = 16;

pub const ACCEPT: &str = "accept";
pub const UNKNOWN_ASN: &str = "ASN не обслуживает ни один сервис каталога";
pub const NOT_RUSSIAN: &str = "не российская сеть";
pub const OPERATOR_ASN: &str = "адресное пространство оператора связи";

pub const ROOT_NO_ANSWER: &str = "нет ответа DNS";
pub const ROOT_UNRESOLVED: &str = "не резолвится (NXDOMAIN или нет A-записей)";

#[derive(Debug, Clone)]
pub struct ExternalSource {
    pub id: String,
    pub url: String,
    pub kind: String,
    pub note: String,
    pub roots: bool,
    pub optional: bool,
    pub categories: Vec<String>,
    pub files: Vec<String>,
}

fn v2fly_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9!._-]{0,80}$").expect("valid v2fly regex"))
}

fn routebat_route_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*route\s+(?:-p\s+)?add\s+(\S+)\s+mask\s+(\S+)").expect("valid regex")
    })
}

pub fn valid_routebat_path(path: &str) -> bool {
    if !(path.ends_with(".bat") || path.ends_with("_domain")) || path.contains('\\') {
        return false;
    }
    path.split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

pub fn covering_prefix(row: &AsnRow, address: u32) -> Ipv4Cidr {
    for length in WIDEN_FLOOR..=MAX_PREFIXLEN {
        let net = Ipv4Cidr::new_loose(address, length);
        if row.start <= net.start() && net.end() <= row.end {
            return net;
        }
    }
    Ipv4Cidr::new_loose(address, MAX_PREFIXLEN)
}

pub fn widen_to_minimum(network: Ipv4Cidr) -> Ipv4Cidr {
    if network.prefix <= MAX_PREFIXLEN {
        network
    } else {
        Ipv4Cidr::new_loose(network.network, MAX_PREFIXLEN)
    }
}

pub fn load_sources(sources_file: &Path) -> Result<(String, Vec<ExternalSource>)> {
    if !sources_file.exists() {
        return Err(AppError::Import(format!("нет {}", sources_file.display())));
    }
    let raw = fs::read_to_string(sources_file)?;
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))?;
    let Some(obj) = doc.as_object() else {
        return Err(AppError::Import(
            "config/external-sources.json: ожидается объект с version=1".to_string(),
        ));
    };
    if obj.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err(AppError::Import(
            "config/external-sources.json: ожидается объект с version=1".to_string(),
        ));
    }
    let Some(table_url) = obj
        .get("asn_table")
        .and_then(|t| t.get("url"))
        .and_then(|u| u.as_str())
    else {
        return Err(AppError::Import(
            "config/external-sources.json: нет asn_table.url".to_string(),
        ));
    };
    let Some(entries) = obj.get("sources").and_then(|v| v.as_array()) else {
        return Err(AppError::Import(
            "config/external-sources.json: пустой список sources".to_string(),
        ));
    };
    if entries.is_empty() {
        return Err(AppError::Import(
            "config/external-sources.json: пустой список sources".to_string(),
        ));
    }

    let mut sources = Vec::new();
    let mut seen = HashSet::new();

    for entry_val in entries {
        let Some(entry) = entry_val.as_object() else {
            return Err(AppError::Import(
                "config/external-sources.json: источник должен быть объектом".to_string(),
            ));
        };
        let Some(id) = entry.get("id").and_then(|v| v.as_str()) else {
            return Err(AppError::Import(
                "config/external-sources.json: некорректный id".to_string(),
            ));
        };
        if !seen.insert(id.to_string()) {
            return Err(AppError::Import(format!(
                "config/external-sources.json: дублирующийся id {id:?}"
            )));
        }
        let Some(kind) = entry.get("kind").and_then(|v| v.as_str()) else {
            return Err(AppError::Import(format!("{id}: отсутствует kind")));
        };
        if !KINDS.contains(&kind) {
            return Err(AppError::Import(format!(
                "{id}: kind должен быть одним из {}",
                KINDS.join(", ")
            )));
        }
        let url_field = if MULTI_FILE_KINDS.contains(&kind) {
            "base_url"
        } else {
            "url"
        };
        let Some(url) = entry.get(url_field).and_then(|v| v.as_str()) else {
            return Err(AppError::Import(format!("{id}: отсутствует {url_field}")));
        };
        if !url.starts_with("https://") {
            return Err(AppError::Import(format!("{id}: url должен быть https")));
        }

        let check_bool = |flag: &str, default_val: bool| -> Result<bool> {
            match entry.get(flag) {
                None => Ok(default_val),
                Some(v) => v.as_bool().ok_or_else(|| {
                    AppError::Import(format!("{id}: {flag} должен быть true или false"))
                }),
            }
        };
        let enabled = check_bool("enabled", true)?;
        let roots = check_bool("roots", false)?;
        let optional = check_bool("optional", false)?;

        let mut categories = Vec::new();
        if kind == "v2fly" {
            let Some(arr) = entry.get("categories").and_then(|v| v.as_array()) else {
                return Err(AppError::Import(format!(
                    "{id}: для v2fly нужны base_url с / на конце и categories"
                )));
            };
            if !url.ends_with('/') || arr.is_empty() {
                return Err(AppError::Import(format!(
                    "{id}: для v2fly нужны base_url с / на конце и categories"
                )));
            }
            for item in arr {
                let Some(name) = item.as_str().filter(|n| v2fly_name_re().is_match(n)) else {
                    return Err(AppError::Import(format!(
                        "{id}: для v2fly некорректная категория {item:?}"
                    )));
                };
                categories.push(name.to_string());
            }
        }

        let mut files = Vec::new();
        if kind == "routebat" {
            let Some(arr) = entry.get("files").and_then(|v| v.as_array()) else {
                return Err(AppError::Import(format!(
                    "{id}: для routebat нужны base_url с / на конце и files"
                )));
            };
            if !url.ends_with('/') || arr.is_empty() || arr.len() > ROUTEBAT_MAX_FILES {
                return Err(AppError::Import(format!(
                    "{id}: для routebat нужны base_url с / на конце и до {ROUTEBAT_MAX_FILES} files"
                )));
            }
            let mut uniq_files = HashSet::new();
            for item in arr {
                let Some(p) = item.as_str().filter(|p| valid_routebat_path(p)) else {
                    return Err(AppError::Import(format!(
                        "{id}: недопустимый путь routebat {item:?}"
                    )));
                };
                if !uniq_files.insert(p.to_string()) {
                    return Err(AppError::Import(format!(
                        "{id}: дублирующийся путь routebat {p}"
                    )));
                }
                files.push(p.to_string());
            }
        }

        if !enabled {
            continue;
        }

        sources.push(ExternalSource {
            id: id.to_string(),
            url: url.to_string(),
            kind: kind.to_string(),
            note: entry
                .get("note")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            roots,
            optional,
            categories,
            files,
        });
    }

    if sources.is_empty() {
        return Err(AppError::Import("все источники отключены".to_string()));
    }
    Ok((table_url.to_string(), sources))
}

pub fn known_asns(
    prefixes: &IndexMap<String, PrefixMeta>,
    asn_expand_file: &Path,
) -> Result<(HashMap<u32, usize>, BTreeSet<u32>)> {
    let mut weight: HashMap<u32, usize> = HashMap::new();
    for meta in prefixes.values() {
        if meta.source == "external" {
            continue;
        }
        if let Some(asn) = meta.asn {
            *weight.entry(asn).or_insert(0) += 1;
        }
    }
    let expand_map = catalog::load_asn_expand(asn_expand_file)?;
    let expand: BTreeSet<u32> = expand_map.into_keys().collect();
    for &asn in &expand {
        weight.entry(asn).or_insert(0);
    }
    Ok((weight, expand))
}

pub fn parse_networks(text: &str) -> Vec<Ipv4Cidr> {
    let mut out = Vec::new();
    for line in strip_utf8_bom(text).lines() {
        let val = line.split('#').next().unwrap_or("").trim();
        if val.is_empty() {
            continue;
        }
        if let Ok(net) = Ipv4Cidr::parse_loose(val) {
            out.push(net);
        }
    }
    out
}

pub fn parse_domains(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in strip_utf8_bom(text).lines() {
        let mut val = line.split('#').next().unwrap_or("").trim();
        for prefix in ["domain:", "full:", "*."] {
            if let Some(rest) = val.strip_prefix(prefix) {
                val = rest;
            }
        }
        if val.is_empty() {
            continue;
        }
        if let Ok(domain) = catalog::normalize_hostname(val, "внешний источник") {
            if !has_local_suffix(&domain) {
                out.push(domain);
            }
        }
    }
    out
}

pub fn parse_v2fly(text: &str) -> (Vec<String>, Vec<String>) {
    let mut rules = Vec::new();
    let mut includes = Vec::new();
    for line in strip_utf8_bom(text).lines() {
        let tokens: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if tokens.is_empty() {
            continue;
        }
        if tokens[1..].contains(&"@ads") {
            continue;
        }
        let mut rule = tokens[0];
        if let Some(inc) = rule.strip_prefix("include:") {
            includes.push(inc.to_string());
            continue;
        }
        let mut stripped = false;
        for prefix in ["domain:", "full:"] {
            if let Some(rest) = rule.strip_prefix(prefix) {
                rule = rest;
                stripped = true;
                break;
            }
        }
        if !stripped && rule.contains(':') {
            continue;
        }
        rules.push(rule.to_string());
    }
    (rules, includes)
}

pub fn expand_v2fly<F>(categories: &[String], mut fetch_many: F) -> Result<Vec<String>>
where
    F: FnMut(&[String]) -> Result<HashMap<String, String>>,
{
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut pending: Vec<String> = categories.to_vec();
    let mut rules = Vec::new();

    while !pending.is_empty() {
        let batch_set: BTreeSet<String> = pending
            .drain(..)
            .filter(|name| !seen.contains(name))
            .collect();
        if batch_set.is_empty() {
            break;
        }
        let batch: Vec<String> = batch_set.into_iter().collect();
        for name in &batch {
            if !v2fly_name_re().is_match(name) {
                return Err(AppError::Import(format!(
                    "v2fly: некорректное имя списка {name:?}"
                )));
            }
            seen.insert(name.clone());
        }
        if seen.len() > V2FLY_MAX_FILES {
            return Err(AppError::Import(format!(
                "v2fly: include разворачивается больше чем в {V2FLY_MAX_FILES} файлов"
            )));
        }
        let texts = fetch_many(&batch)?;
        for name in &batch {
            let text = texts.get(name).ok_or_else(|| {
                AppError::Import(format!("v2fly: не получен файл категории {name}"))
            })?;
            let (found, includes) = parse_v2fly(text);
            rules.extend(found);
            pending.extend(includes);
        }
    }
    Ok(rules)
}

fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn fetch_files<F>(
    base: &str,
    names: &[String],
    lossy_utf8: bool,
    fetch_fn: &F,
) -> Result<HashMap<String, String>>
where
    F: Fn(&str, usize) -> Result<Vec<u8>> + Sync,
{
    let results: Mutex<HashMap<String, Result<String>>> = Mutex::new(HashMap::new());
    let next_idx = AtomicUsize::new(0);
    let workers = DOWNLOAD_WORKERS.min(names.len().max(1));

    thread::scope(|scope| {
        for _ in 0..workers {
            let names_ref = names;
            let next_ref = &next_idx;
            let res_ref = &results;
            scope.spawn(move || {
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(name) = names_ref.get(idx) else {
                        break;
                    };
                    let url = format!("{base}{}", percent_encode_path(name));
                    let decoded = fetch_fn(&url, MAX_SOURCE_BYTES).and_then(|bytes| {
                        if lossy_utf8 {
                            Ok(strip_utf8_bom(&String::from_utf8_lossy(&bytes)).to_string())
                        } else {
                            let s = String::from_utf8(bytes).map_err(|e| {
                                AppError::Import(format!("{url}: невалидный UTF-8 ({e})"))
                            })?;
                            Ok(strip_utf8_bom(&s).to_string())
                        }
                    });
                    if let Ok(mut guard) = res_ref.lock() {
                        guard.insert(name.clone(), decoded);
                    }
                }
            });
        }
    });

    let mut out = HashMap::with_capacity(names.len());
    for (k, res) in results.into_inner().unwrap_or_default() {
        out.insert(k, res?);
    }
    Ok(out)
}

pub fn fetch_routebat<F>(source: &ExternalSource, fetch_fn: &F) -> Result<String>
where
    F: Fn(&str, usize) -> Result<Vec<u8>> + Sync,
{
    let texts = fetch_files(&source.url, &source.files, true, fetch_fn)?;
    let mut chunks = Vec::new();
    for path in &source.files {
        let content = &texts[path];
        if path.ends_with(".bat") {
            chunks.push(content.clone());
        } else {
            for line in content.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    chunks.push(format!("domain:{trimmed}"));
                }
            }
        }
    }
    Ok(chunks.join("\n"))
}

pub fn parse_route_mask(mask: &str) -> Option<u8> {
    let addr: Ipv4Addr = mask.parse().ok()?;
    let val = u32::from(addr);
    let ones = val.count_ones() as u8;
    if ones == 0 {
        return None;
    }
    let expected = (!0u32) << (32 - ones);
    if val == expected { Some(ones) } else { None }
}

pub fn parse_routebat(text: &str) -> (Vec<Ipv4Cidr>, Vec<String>) {
    let mut networks = Vec::new();
    let mut domain_lines = Vec::new();
    for line in strip_utf8_bom(text).lines() {
        if line.starts_with("domain:") {
            domain_lines.push(line);
            continue;
        }
        let Some(cap) = routebat_route_re().captures(line) else {
            continue;
        };
        let Some(prefix) = parse_route_mask(&cap[2]) else {
            continue;
        };
        if let Ok(ip) = cap[1].parse::<Ipv4Addr>() {
            networks.push(Ipv4Cidr::new_loose(u32::from(ip), prefix));
        }
    }
    (networks, parse_domains(&domain_lines.join("\n")))
}

pub fn parse_source(text: &str, kind: &str) -> Result<(Vec<Ipv4Cidr>, Vec<String>)> {
    match kind {
        "cidr" => Ok((parse_networks(text), Vec::new())),
        "domains" | "v2fly" => Ok((Vec::new(), parse_domains(text))),
        "routebat" => Ok(parse_routebat(text)),
        "amnezia" => {
            let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(text))
                .map_err(|e| AppError::Import(format!("Amnezia: невалидный JSON ({e})")))?;
            let Some(arr) = doc.as_array() else {
                return Err(AppError::Import(
                    "Amnezia: ожидается JSON-массив".to_string(),
                ));
            };
            let mut domains = Vec::new();
            let mut networks = Vec::new();
            for item in arr {
                let Some(obj) = item.as_object() else {
                    return Err(AppError::Import(
                        "Amnezia: запись должна содержать hostname".to_string(),
                    ));
                };
                let Some(hostname) = obj.get("hostname").and_then(|v| v.as_str()) else {
                    return Err(AppError::Import(
                        "Amnezia: запись должна содержать hostname".to_string(),
                    ));
                };
                let nets = parse_networks(hostname);
                if !nets.is_empty() {
                    networks.extend(nets);
                } else {
                    domains.extend(parse_domains(hostname));
                }

                if let Some(single_val) = obj.get("ip") {
                    let Some(single) = single_val.as_str() else {
                        return Err(AppError::Import(
                            "Amnezia: ip должен быть строкой".to_string(),
                        ));
                    };
                    networks.extend(parse_networks(single));
                }
                if let Some(ips_val) = obj.get("ips") {
                    let Some(ips_arr) = ips_val.as_array() else {
                        return Err(AppError::Import(
                            "Amnezia: ips должен быть списком строк".to_string(),
                        ));
                    };
                    for ip_item in ips_arr {
                        let Some(ip_str) = ip_item.as_str() else {
                            return Err(AppError::Import(
                                "Amnezia: ips должен быть списком строк".to_string(),
                            ));
                        };
                        networks.extend(parse_networks(ip_str));
                    }
                }
            }
            Ok((networks, domains))
        }
        other => Err(AppError::Import(format!("неизвестный kind: {other}"))),
    }
}

pub fn classify<'a>(
    network: Ipv4Cidr,
    table: &'a AsnTable,
    weight: &HashMap<u32, usize>,
    expand: &BTreeSet<u32>,
) -> (String, Option<&'a AsnRow>) {
    if !network.is_global() {
        return ("не публичная сеть".to_string(), None);
    }
    if network.prefix < MIN_PREFIXLEN {
        return (format!("шире допустимой /{MIN_PREFIXLEN}"), None);
    }
    let rows = table.covering_rows(network);
    if rows.is_empty() {
        return (
            "нет в таблице IP→ASN или сеть не анонсируется".to_string(),
            None,
        );
    }
    let first = rows[0];
    if rows.iter().any(|r| r.asn != first.asn) {
        return ("сеть пересекает разные ASN".to_string(), None);
    }
    if is_denied_asn(first.asn) {
        return ("глобальный CDN или облако".to_string(), Some(first));
    }
    if rows
        .iter()
        .any(|r| !is_russian(r.asn, &r.country, &r.as_name))
    {
        return (NOT_RUSSIAN.to_string(), Some(first));
    }
    if !weight.contains_key(&first.asn) {
        return (UNKNOWN_ASN.to_string(), Some(first));
    }
    if !expand.contains(&first.asn)
        && table.announced.get(&first.asn).copied().unwrap_or(0) > MAX_ASN_ADDRESSES
    {
        return (OPERATOR_ASN.to_string(), Some(first));
    }
    (ACCEPT.to_string(), Some(first))
}

pub fn root_verdict(answer: &DnsAnswer, table: &AsnTable) -> (String, Vec<u32>) {
    if answer.status == DnsStatus::Fail {
        return (ROOT_NO_ANSWER.to_string(), Vec::new());
    }
    if answer.addresses.is_empty() {
        return (ROOT_UNRESOLVED.to_string(), Vec::new());
    }
    let mut good: BTreeSet<u32> = BTreeSet::new();
    let mut bad: HashMap<&'static str, BTreeSet<u32>> = HashMap::new();
    for address in &answer.addresses {
        let (verdict, row) = address_verdict(address, table);
        if verdict == ADDR_ACCEPT {
            if let Some(r) = row {
                good.insert(r.asn);
            }
        } else {
            let set = bad.entry(verdict).or_default();
            if let Some(r) = row {
                set.insert(r.asn);
            }
        }
    }
    if !bad.is_empty() {
        let worst = REASON_ORDER
            .iter()
            .copied()
            .find(|r| bad.contains_key(r))
            .unwrap_or(NOT_RUSSIAN);
        let asns = bad.remove(worst).unwrap_or_default().into_iter().collect();
        return (worst.to_string(), asns);
    }
    (ACCEPT.to_string(), good.into_iter().collect())
}

#[allow(clippy::type_complexity)]
pub fn select_roots_with_answers(
    candidates: &BTreeMap<String, BTreeSet<String>>,
    answers: &BTreeMap<String, DnsAnswer>,
    table: &AsnTable,
    previous: &BTreeMap<String, ExternalRootMeta>,
) -> Result<(
    BTreeMap<String, ExternalRootMeta>,
    BTreeMap<String, (String, Vec<u32>)>,
    usize,
)> {
    if candidates.is_empty() {
        return Ok((BTreeMap::new(), BTreeMap::new(), 0));
    }
    let answered = answers
        .values()
        .filter(|a| a.status != DnsStatus::Fail)
        .count();
    println!(
        "корни: {} кандидатов, DNS ответил по {answered}",
        candidates.len()
    );
    if (answered as f64) < (candidates.len() as f64) * MIN_RESOLVED_SHARE {
        return Err(AppError::Import(
            "DNS ответил меньше чем по 60% кандидатов в корни — похоже на троттлинг".to_string(),
        ));
    }

    let mut accepted: BTreeMap<String, ExternalRootMeta> = BTreeMap::new();
    let mut rejected: BTreeMap<String, (String, Vec<u32>)> = BTreeMap::new();

    for (domain, src_set) in candidates {
        let sources: Vec<String> = src_set.iter().cloned().collect();
        let ans = answers.get(domain).cloned().unwrap_or_else(DnsAnswer::fail);
        if ans.status == DnsStatus::Fail {
            if let Some(prev_meta) = previous.get(domain) {
                accepted.insert(
                    domain.clone(),
                    ExternalRootMeta {
                        sources,
                        asn: prev_meta.asn.clone(),
                    },
                );
                continue;
            }
        }
        let (verdict, asns) = root_verdict(&ans, table);
        if verdict == ACCEPT {
            accepted.insert(domain.clone(), ExternalRootMeta { sources, asn: asns });
        } else {
            rejected.insert(domain.clone(), (verdict, asns));
        }
    }

    let mut ordered: Vec<String> = accepted.keys().cloned().collect();
    ordered.sort_by(|a, b| {
        accepted[b]
            .sources
            .len()
            .cmp(&accepted[a].sources.len())
            .then_with(|| a.cmp(b))
    });
    let root_limit_msg = format!("не влез в потолок {MAX_EXTERNAL_ROOTS} корней");
    for dropped_domain in ordered.iter().skip(MAX_EXTERNAL_ROOTS) {
        rejected.insert(dropped_domain.clone(), (root_limit_msg.clone(), Vec::new()));
    }
    let roots_dropped = ordered.len().saturating_sub(MAX_EXTERNAL_ROOTS);
    let mut kept = BTreeMap::new();
    for d in ordered.into_iter().take(MAX_EXTERNAL_ROOTS) {
        if let Some(m) = accepted.remove(&d) {
            kept.insert(d, m);
        }
    }
    Ok((kept, rejected, roots_dropped))
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SourceStat {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    pub parsed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub networks: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domains: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted_domains: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roots: Option<usize>,
}

#[allow(clippy::too_many_arguments)]
pub fn build_report(
    sources: &[ExternalSource],
    stats: &IndexMap<String, SourceStat>,
    rejected: &HashMap<String, usize>,
    unknown_asn: &HashMap<(u32, String), usize>,
    foreign: &HashMap<String, usize>,
    new_domains: &[String],
    accepted: usize,
    dropped_by_limit: usize,
    limit: usize,
    roots: &BTreeMap<String, ExternalRootMeta>,
    root_rejected: &BTreeMap<String, (String, Vec<u32>)>,
    roots_dropped: usize,
) -> String {
    let today = Local::now().format("%Y-%m-%d").to_string();
    let mut lines = vec![
        "# Внешние источники — отчёт импорта".to_string(),
        String::new(),
        format!(
            "Сборка {today}. Файл генерируется `amnezia-route-sync import-external`, правки руками бессмысленны."
        ),
        String::new(),
        "## Источники".to_string(),
        String::new(),
        "| Источник | Уникальных IP/CIDR | Принято IP/CIDR | Домены | Новые поддомены | Корни |"
            .to_string(),
        "|---|---:|---:|---:|---:|---:|".to_string(),
    ];

    let mut skipped = Vec::new();
    for src in sources {
        if let Some(st) = stats.get(&src.id) {
            if let Some(ref reason) = st.skipped {
                skipped.push(format!("- ⚠️ `{}` пропущен: {reason}", src.id));
                lines.push(format!("| `{}` | — | — | — | — | — |", src.id));
                continue;
            }
            lines.push(format!(
                "| `{}` | {} | {} | {} | {} | {} |",
                src.id,
                st.networks.unwrap_or(0),
                st.accepted.unwrap_or(0),
                st.domains.unwrap_or(0),
                st.accepted_domains.unwrap_or(0),
                st.roots.unwrap_or(0)
            ));
        }
    }
    if !skipped.is_empty() {
        lines.push(String::new());
        lines.push(
            "Необязательные источники, не давшие данных в этот раз (импорт прошёл без них):"
                .to_string(),
        );
        lines.push(String::new());
        lines.extend(skipped);
    }

    lines.push(String::new());
    lines.push(format!(
        "После объединения внутри проверенных диапазонов IP→ASN принято сетей: **{accepted}** (потолок {limit})."
    ));
    lines.push(String::new());

    if dropped_by_limit > 0 {
        lines.push(format!(
            "⚠️ Потолок срезал **{dropped_by_limit}** сетей, прошедших проверку. Подними `--limit`, если Amnezia переваривает список, или сузь источники."
        ));
        lines.push(String::new());
    }

    lines.extend([
        "## Почему отсеяно".to_string(),
        String::new(),
        "| Причина | Сетей |".to_string(),
        "|---|---|".to_string(),
    ]);
    let mut rej_sorted: Vec<(&String, &usize)> = rejected.iter().collect();
    rej_sorted.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    for (reason, count) in rej_sorted {
        lines.push(format!("| {reason} | {count} |"));
    }

    if !foreign.is_empty() {
        let mut top: Vec<(&String, &usize)> = foreign.iter().collect();
        top.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let summary = top
            .into_iter()
            .take(12)
            .map(|(code, cnt)| format!("{code} — {cnt}"))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(String::new());
        lines.push(format!(
            "Зарубежные сети по странам: {summary}. Именно ради этих записей и написан фильтр: попади они в direct, часть трафика ушла бы мимо VPN с домашнего адреса."
        ));
    }

    lines.extend([
        String::new(),
        "## Российские ASN, которых нет в каталоге".to_string(),
        String::new(),
        "Сети этих ASN отклонены, потому что ни один сервис каталога на них не живёт. Если среди них окажется CDN российского сервиса — его место в `config/asn-expand.json`, а не здесь. ASN операторов связи не добавляем никогда: их адресное пространство огромно и в direct не нужно.".to_string(),
        String::new(),
        "| ASN | Имя | Сетей |".to_string(),
        "|---|---|---|".to_string(),
    ]);
    let mut unk_sorted: Vec<(&(u32, String), &usize)> = unknown_asn.iter().collect();
    unk_sorted.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.0.cmp(&b.0.0)));
    for ((asn, name), count) in unk_sorted.into_iter().take(REPORT_ASN_LIMIT) {
        lines.push(format!("| AS{asn} | {name} | {count} |"));
    }

    let mut root_reasons: HashMap<&str, usize> = HashMap::new();
    for (reason, _) in root_rejected.values() {
        *root_reasons.entry(reason.as_str()).or_insert(0) += 1;
    }
    lines.extend([
        String::new(),
        format!("## Корневые домены — принято {}", roots.len()),
        String::new(),
        format!(
            "Домены вне каталога из источников с флагом `roots`. Корень принимается, только если у него есть IPv4 и все адреса российские и не принадлежат глобальным CDN; такие корни идут только в полный список, не в lite. Потолок — {MAX_EXTERNAL_ROOTS}{}. Отказы по каждому домену — в `external-candidates.json`, поле `reason`.",
            if roots_dropped > 0 {
                format!(", срезано **{roots_dropped}**")
            } else {
                String::new()
            }
        ),
        String::new(),
        "| Причина отказа | Доменов |".to_string(),
        "|---|---:|".to_string(),
    ]);
    let mut rr_sorted: Vec<(&str, usize)> = root_reasons.into_iter().collect();
    rr_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    if rr_sorted.is_empty() {
        lines.push("| — | 0 |".to_string());
    } else {
        for (reason, count) in rr_sorted {
            lines.push(format!("| {reason} | {count} |"));
        }
    }

    lines.extend([
        String::new(),
        format!("## Домены вне каталога — {}", new_domains.len()),
        String::new(),
        "Новые поддомены сервисов каталога и принятые корни добавлены в полный список автоматически; их источники указаны в `data/external.json`. Ниже — остальные кандидаты для ручной проверки. Полный список без обрезки, с происхождением каждой записи: [`external-candidates.json`](external-candidates.json).".to_string(),
        String::new(),
    ]);
    if new_domains.is_empty() {
        lines.push("Нет — каталог покрывает все домены источников.".to_string());
    } else {
        lines.push("```".to_string());
        for d in new_domains.iter().take(REPORT_DOMAIN_LIMIT) {
            lines.push(d.clone());
        }
        if new_domains.len() > REPORT_DOMAIN_LIMIT {
            lines.push(format!("… ещё {}", new_domains.len() - REPORT_DOMAIN_LIMIT));
        }
        lines.push("```".to_string());
    }
    lines.push(String::new());
    lines.join("\n")
}

#[derive(Debug, Clone)]
pub struct ImportExternalOptions {
    pub root: PathBuf,
    pub output: Option<PathBuf>,
    pub report: Option<PathBuf>,
    pub candidates: Option<PathBuf>,
    pub asn_table: Option<PathBuf>,
    pub limit: usize,
    pub dry_run: bool,
}

fn fetch_single_source(source: &ExternalSource) -> Result<String> {
    let fetch_raw = |url: &str, max_bytes: usize| http_get(url, max_bytes, 70);
    if source.kind == "v2fly" {
        let expanded = expand_v2fly(&source.categories, |batch| {
            fetch_files(&source.url, batch, false, &fetch_raw)
        })?;
        Ok(expanded.join("\n"))
    } else if source.kind == "routebat" {
        fetch_routebat(source, &fetch_raw)
    } else {
        let bytes = fetch_raw(&source.url, MAX_SOURCE_BYTES)?;
        let s = String::from_utf8(bytes)
            .map_err(|e| AppError::Import(format!("{}: невалидный UTF-8 ({e})", source.id)))?;
        Ok(strip_utf8_bom(&s).to_string())
    }
}

pub fn run_import_external(options: &ImportExternalOptions) -> Result<()> {
    if options.limit == 0 {
        return Err(AppError::Import(
            "--limit должен быть положительным".to_string(),
        ));
    }
    let paths = RepoPaths::from_root(&options.root);
    let output = options
        .output
        .clone()
        .unwrap_or_else(|| paths.external_file.clone());
    let report_path = options
        .report
        .clone()
        .unwrap_or_else(|| paths.root.join("data").join("external-report.md"));
    let candidates_path = options
        .candidates
        .clone()
        .unwrap_or_else(|| paths.root.join("data").join("external-candidates.json"));

    let (table_url, sources) = load_sources(&paths.sources_file)?;
    let current_prefixes = catalog::load_prefixes(&paths.prefixes_file)?;
    let (weight, expand) = known_asns(&current_prefixes, &paths.asn_expand_file)?;
    if weight.is_empty() {
        return Err(AppError::Import(
            "нет data/prefixes.json — сначала запусти amnezia-route-sync refresh-prefixes"
                .to_string(),
        ));
    }
    println!(
        "каталог знает {} ASN, из них {} разворачиваются целиком",
        weight.len(),
        expand.len()
    );

    let table = catalog::load_asn_table(&table_url, options.asn_table.as_deref())?;
    println!("таблица IP→ASN: {} диапазонов", table.len());

    let downloaded: Mutex<HashMap<String, Result<String>>> = Mutex::new(HashMap::new());
    let next_src = AtomicUsize::new(0);
    let dl_workers = DOWNLOAD_WORKERS.min(sources.len().max(1));
    thread::scope(|scope| {
        for _ in 0..dl_workers {
            let sources_ref = &sources;
            let next_ref = &next_src;
            let dl_ref = &downloaded;
            scope.spawn(move || {
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(src) = sources_ref.get(idx) else {
                        break;
                    };
                    let res = fetch_single_source(src);
                    if let Ok(mut guard) = dl_ref.lock() {
                        guard.insert(src.id.clone(), res);
                    }
                }
            });
        }
    });
    let mut downloaded_map = downloaded.into_inner().unwrap_or_default();

    let mut texts: HashMap<String, Option<String>> = HashMap::new();
    let mut failures: HashMap<String, String> = HashMap::new();
    for src in &sources {
        match downloaded_map.remove(&src.id) {
            Some(Ok(text)) => {
                texts.insert(src.id.clone(), Some(text));
            }
            Some(Err(err)) => {
                if !src.optional {
                    return Err(err);
                }
                texts.insert(src.id.clone(), None);
                let msg: String = format!("не загрузился: {err}").chars().take(300).collect();
                failures.insert(src.id.clone(), msg);
            }
            None => {
                if !src.optional {
                    return Err(AppError::Import(format!("не загружен источник {}", src.id)));
                }
                texts.insert(src.id.clone(), None);
                failures.insert(src.id.clone(), "не загрузился".to_string());
            }
        }
    }

    let existing = NetworkIndex::new(
        current_prefixes
            .iter()
            .filter(|(_, m)| m.source != "external")
            .filter_map(|(k, _)| Ipv4Cidr::parse_strict(k).ok()),
    );
    let services = catalog::load_catalog(&paths.services_dir)?;
    let catalog_domain_set: BTreeSet<String> = catalog::catalog_domains(&services, &TIERS)
        .into_iter()
        .collect();

    let mut previous_sources: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
    let mut previous_roots = BTreeMap::new();
    if output.exists() {
        if let Ok(raw) = fs::read_to_string(&output) {
            if let Ok(doc) = serde_json::from_str::<serde_json::Value>(strip_utf8_bom(&raw)) {
                if let Some(obj) = doc.get("sources").and_then(|s| s.as_object()) {
                    previous_sources = obj.clone();
                }
            }
        }
        previous_roots = catalog::load_external_roots(&services, &output).unwrap_or_default();
    }

    let mut stats: IndexMap<String, SourceStat> = IndexMap::new();
    let mut rejected: HashMap<String, usize> = HashMap::new();
    let mut unknown_asn: HashMap<(u32, String), usize> = HashMap::new();
    let mut foreign: HashMap<String, usize> = HashMap::new();
    let mut candidates: HashMap<String, PrefixMeta> = HashMap::new();
    let mut external_domains: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut imported_domains: BTreeMap<String, ExternalDomainMeta> = BTreeMap::new();
    let mut root_candidates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut classified_cache: HashMap<Ipv4Cidr, (String, Option<AsnRow>)> = HashMap::new();

    for src in &sources {
        let prev = previous_sources.get(&src.id);
        let prev_url = prev
            .and_then(|p| p.get("url"))
            .and_then(|u| u.as_str())
            .unwrap_or("");
        let prev_parsed = prev
            .and_then(|p| p.get("parsed"))
            .and_then(|n| n.as_u64())
            .unwrap_or(0) as usize;

        let mut problem = failures.get(&src.id).cloned();
        let mut raw_networks = Vec::new();
        let mut raw_domains = Vec::new();

        if problem.is_none() {
            if let Some(Some(text)) = texts.get(&src.id) {
                match parse_source(text, &src.kind) {
                    Ok((nets, doms)) => {
                        raw_networks = nets;
                        raw_domains = doms;
                    }
                    Err(err) => {
                        if !src.optional {
                            return Err(err);
                        }
                        problem = Some(
                            format!("формат не распознан: {err}")
                                .chars()
                                .take(300)
                                .collect(),
                        );
                    }
                }
            }
        }

        let uniq_networks: Vec<Ipv4Cidr> = raw_networks
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let uniq_domains: Vec<String> = raw_domains
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        if problem.is_none() && uniq_networks.is_empty() && uniq_domains.is_empty() {
            problem = Some("источник пуст или формат изменился".to_string());
        }
        let raw_total = raw_networks.len() + raw_domains.len();
        if problem.is_none()
            && prev_url == src.url
            && (raw_total as f64) < (prev_parsed as f64) * 0.5
        {
            problem = Some("источник потерял больше половины записей".to_string());
        }

        if let Some(prob) = problem {
            if !src.optional {
                return Err(AppError::Import(format!("{}: {prob}", src.id)));
            }
            eprintln!("ПРЕДУПРЕЖДЕНИЕ: {} пропущен — {prob}", src.id);
            stats.insert(
                src.id.clone(),
                SourceStat {
                    url: src.url.clone(),
                    skipped: Some(prob),
                    parsed: if prev_url == src.url { prev_parsed } else { 0 },
                    ..Default::default()
                },
            );
            continue;
        }

        let mut accepted_domains = 0usize;
        for domain in &uniq_domains {
            external_domains
                .entry(domain.clone())
                .or_default()
                .insert(src.id.clone());
            if let Some(parent) = external_domain_parent(domain, &catalog_domain_set) {
                let meta =
                    imported_domains
                        .entry(domain.clone())
                        .or_insert_with(|| ExternalDomainMeta {
                            parent,
                            sources: Vec::new(),
                        });
                meta.sources.push(src.id.clone());
                accepted_domains += 1;
            } else if src.roots && !catalog_domain_set.contains(domain) {
                root_candidates
                    .entry(domain.clone())
                    .or_default()
                    .insert(src.id.clone());
            }
        }

        let mut accepted_here = 0usize;
        for &raw_net in &uniq_networks {
            let mut network = widen_to_minimum(raw_net);
            let (verdict, row_opt) = classified_cache
                .entry(network)
                .or_insert_with(|| {
                    let (v, r) = classify(network, &table, &weight, &expand);
                    (v, r.cloned())
                })
                .clone();

            if verdict != ACCEPT || row_opt.is_none() {
                *rejected.entry(verdict.clone()).or_insert(0) += 1;
                if let Some(row) = row_opt {
                    if verdict == UNKNOWN_ASN {
                        let short_name: String = row.as_name.chars().take(60).collect();
                        *unknown_asn.entry((row.asn, short_name)).or_insert(0) += 1;
                    }
                    if verdict == NOT_RUSSIAN {
                        let code = if row.country.is_empty() {
                            "??".to_string()
                        } else {
                            row.country
                        };
                        *foreign.entry(code).or_insert(0) += 1;
                    }
                }
                continue;
            }
            let row = row_opt.unwrap();
            let broader = covering_prefix(&row, network.start());
            if network.subnet_of(broader) {
                network = broader;
            }
            if existing.contains(network) {
                *rejected
                    .entry("уже покрыто снапшотом".to_string())
                    .or_insert(0) += 1;
                continue;
            }
            let key = network.to_string();
            let entry = candidates.entry(key).or_insert_with(|| PrefixMeta {
                asn: Some(row.asn),
                as_name: row.as_name.clone(),
                cc: row.country.clone(),
                services: Vec::new(),
                source: "external".to_string(),
                sources: Vec::new(),
            });
            if !entry.sources.contains(&src.id) {
                entry.sources.push(src.id.clone());
            }
            accepted_here += 1;
        }

        stats.insert(
            src.id.clone(),
            SourceStat {
                url: src.url.clone(),
                skipped: None,
                parsed: raw_total,
                networks: Some(uniq_networks.len()),
                domains: Some(uniq_domains.len()),
                accepted: Some(accepted_here),
                accepted_domains: Some(accepted_domains),
                roots: None,
            },
        );
        println!(
            "{}: {} IP/CIDR → {accepted_here}, {} доменов → {accepted_domains} новых поддоменов",
            src.id,
            uniq_networks.len(),
            uniq_domains.len()
        );
    }

    if imported_domains.len() > MAX_EXTERNAL_DOMAINS {
        return Err(AppError::Import(format!(
            "новых поддоменов слишком много: {}",
            imported_domains.len()
        )));
    }
    for meta in imported_domains.values_mut() {
        meta.sources.sort();
        meta.sources.dedup();
    }
    println!(
        "классифицировано {} уникальных сетей; новых поддоменов {}",
        classified_cache.len(),
        imported_domains.len()
    );

    let root_names: Vec<String> = root_candidates.keys().cloned().collect();
    let root_answers = if root_names.is_empty() {
        BTreeMap::new()
    } else {
        resolve_many(&root_names, WORKERS)?
    };
    let (roots, root_rejected, roots_dropped) =
        select_roots_with_answers(&root_candidates, &root_answers, &table, &previous_roots)?;

    for meta in roots.values() {
        for id in &meta.sources {
            if let Some(st) = stats.get_mut(id) {
                st.roots = Some(st.roots.unwrap_or(0) + 1);
            }
        }
    }
    println!(
        "корни: принято {}, отклонено {}{}",
        roots.len(),
        root_rejected.len(),
        if roots_dropped > 0 {
            format!(", срезано потолком {roots_dropped}")
        } else {
            String::new()
        }
    );

    let mut ordered_candidates: Vec<(Ipv4Cidr, String, PrefixMeta)> = candidates
        .into_iter()
        .map(|(k, mut v)| {
            v.sources.sort();
            let net = Ipv4Cidr::parse_strict(&k).expect("validated CIDR");
            (net, k, v)
        })
        .collect();
    ordered_candidates.sort_by(|(net_a, _, meta_a), (net_b, _, meta_b)| {
        let asn_a = meta_a.asn.unwrap_or(0);
        let asn_b = meta_b.asn.unwrap_or(0);
        let in_exp_a = if expand.contains(&asn_a) { 0u8 } else { 1u8 };
        let in_exp_b = if expand.contains(&asn_b) { 0u8 } else { 1u8 };
        let w_a = weight.get(&asn_a).copied().unwrap_or(0);
        let w_b = weight.get(&asn_b).copied().unwrap_or(0);
        in_exp_a
            .cmp(&in_exp_b)
            .then_with(|| w_b.cmp(&w_a))
            .then_with(|| net_a.prefix.cmp(&net_b.prefix))
            .then_with(|| net_a.network.cmp(&net_b.network))
    });

    let mut deduped_candidates: Vec<(Ipv4Cidr, String, PrefixMeta)> =
        Vec::with_capacity(ordered_candidates.len());
    let mut accepted_bounds: Vec<Ipv4Cidr> = Vec::new();
    for (net, k, v) in ordered_candidates {
        if accepted_bounds.iter().any(|&b| net.subnet_of(b)) {
            *rejected
                .entry("уже покрыто более широким внешним префиксом".to_string())
                .or_insert(0) += 1;
            continue;
        }
        accepted_bounds.push(net);
        deduped_candidates.push((net, k, v));
    }

    let dropped_by_limit = deduped_candidates.len().saturating_sub(options.limit);
    let mut kept_vec: Vec<(Ipv4Cidr, String, PrefixMeta)> =
        deduped_candidates.into_iter().take(options.limit).collect();
    kept_vec.sort_by_key(|(net, _, _)| *net);

    let collapsed_kept = crate::ipv4::collapse_cidrs(kept_vec.iter().map(|(n, _, _)| *n));
    let total_addrs: u64 = collapsed_kept.iter().map(|n| n.num_addresses()).sum();
    let total_rejected: usize = rejected.values().sum();
    let mut kept = IndexMap::with_capacity(kept_vec.len());
    for (_, k, v) in kept_vec {
        kept.insert(k, v);
    }

    println!(
        "итого принято {} сетей, {total_addrs} адресов; отклонено {total_rejected}{}",
        kept.len(),
        if dropped_by_limit > 0 {
            format!(", срезано потолком {dropped_by_limit}")
        } else {
            String::new()
        }
    );

    let new_domains: Vec<String> = external_domains
        .keys()
        .filter(|d| {
            !catalog_domain_set.contains(*d)
                && !imported_domains.contains_key(*d)
                && !roots.contains_key(*d)
        })
        .cloned()
        .collect();

    if options.dry_run {
        println!("  доменов вне каталога: {}", new_domains.len());
        return Ok(());
    }

    let report = build_report(
        &sources,
        &stats,
        &rejected,
        &unknown_asn,
        &foreign,
        &new_domains,
        kept.len(),
        dropped_by_limit,
        options.limit,
        &roots,
        &root_rejected,
        roots_dropped,
    );

    #[derive(Serialize)]
    struct ExternalDoc {
        version: u32,
        updated: String,
        source: &'static str,
        asn_table: String,
        prefix_count: usize,
        rejected_count: usize,
        dropped_by_limit: usize,
        domain_count: usize,
        root_count: usize,
        roots_dropped: usize,
        sources: IndexMap<String, SourceStat>,
        prefixes: IndexMap<String, PrefixMeta>,
        domains: BTreeMap<String, ExternalDomainMeta>,
        roots: BTreeMap<String, ExternalRootMeta>,
    }

    #[derive(Serialize)]
    struct CandidateEntry {
        sources: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        asn: Vec<u32>,
    }

    #[derive(Serialize)]
    struct CandidatesDoc {
        version: u32,
        updated: String,
        domains: BTreeMap<String, CandidateEntry>,
    }

    let today = Local::now().format("%Y-%m-%d").to_string();
    let ext_doc = ExternalDoc {
        version: 1,
        updated: today.clone(),
        source: "внешние списки, проверенные по таблице IP→ASN",
        asn_table: table_url,
        prefix_count: kept.len(),
        rejected_count: total_rejected,
        dropped_by_limit,
        domain_count: imported_domains.len(),
        root_count: roots.len(),
        roots_dropped,
        sources: stats,
        prefixes: kept,
        domains: imported_domains,
        roots,
    };

    let mut cand_domains = BTreeMap::new();
    for domain in &new_domains {
        let srcs: Vec<String> = external_domains
            .get(domain)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        let (reason, asn) = match root_rejected.get(domain) {
            Some((r, a)) => (Some(r.clone()), a.clone()),
            None => (None, Vec::new()),
        };
        cand_domains.insert(
            domain.clone(),
            CandidateEntry {
                sources: srcs,
                reason,
                asn,
            },
        );
    }

    let cand_doc = CandidatesDoc {
        version: 1,
        updated: today,
        domains: cand_domains,
    };

    atomic_write(&output, &json_bytes(&ext_doc)?)?;
    atomic_write(&report_path, report.as_bytes())?;
    atomic_write(&candidates_path, &json_bytes(&cand_doc)?)?;
    println!(
        "записаны {}, {} и {}",
        output.display(),
        report_path.display(),
        candidates_path.display()
    );
    Ok(())
}
