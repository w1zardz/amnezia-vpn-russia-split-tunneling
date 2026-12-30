use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use flate2::read::GzDecoder;
use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};
use crate::ipv4::{
    Ipv4Cidr, MIN_PREFIXLEN, is_global_ipv4, parse_canonical_ipv4, parse_public_cidr,
};
use crate::util::{atomic_write, http_get, json_bytes, strip_utf8_bom};

pub const MAX_EXTERNAL_DOMAINS: usize = 1_500;
pub const MAX_EXTERNAL_ROOTS: usize = 2_500;
pub const MAX_DOMAIN_IPS: usize = 8;
pub const MAX_TABLE_BYTES: usize = 33_554_432;
pub const MAX_TABLE_UNPACKED_BYTES: usize = 134_217_728;

pub const LOCAL_SUFFIXES: [&str; 9] = [
    ".arpa",
    ".local",
    ".localhost",
    ".lan",
    ".internal",
    ".home",
    ".invalid",
    ".test",
    ".example",
];

pub const TIERS: [&str; 2] = ["core", "extended"];

pub const DENY_ASN: &[u32] = &[
    13335, // Cloudflare
    15169, 396982, 19527, // Google
    16509, 14618, 8987, // Amazon
    8075, 8068, 8069, // Microsoft
    20940, 16625, 12222, 21342, 32787, // Akamai
    54113, // Fastly
    32934, // Meta
    2906,  // Netflix
    13414, // X/Twitter
    36459, // GitHub
    14061, // DigitalOcean
    24940, // Hetzner
    16276, // OVH
    63949, 20473, // Akamai/Linode, Vultr
    60068, 9009, // Datacamp/M247
];

pub const SHARED_HOSTING_ASN: &[u32] = &[
    49505, 50340,  // Selectel
    197695, // Reg.ru
    9123,   // Timeweb
    198610, // Beget
    210644, // Aeza
    48282,  // VDSina
    25532,  // Masterhost
    210079, // Eurobyte
    211183, // AdminVPS
];

pub const ALLOW_ASN: &[u32] = &[
    197068, 209671, 211112, 200449, // Qrator Labs
    51115,  // HighLoadLab (HLL / Qrator CDN)
    59796, 43298, // StormWall / StormNetworks
    57724, 262254, 59692, 49612, // DDoS-Guard
    208972, 201706, // Servicepipe
    60922,  // Variti
    209030, // Kaspersky DDoS Protection
    207104, // BI.ZONE WAF
    202614, // Kinescope CDN
];

pub const TELEGRAM_SUBNETS_RAW: [&str; 9] = [
    "91.108.56.0/22",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.16.0/22",
    "91.108.12.0/22",
    "149.154.160.0/20",
    "91.105.192.0/23",
    "91.108.20.0/22",
    "185.76.151.0/24",
];

pub fn telegram_subnets() -> &'static [Ipv4Cidr] {
    static SUBNETS: OnceLock<Vec<Ipv4Cidr>> = OnceLock::new();
    SUBNETS.get_or_init(|| {
        TELEGRAM_SUBNETS_RAW
            .iter()
            .map(|s| Ipv4Cidr::parse_strict(s).expect("valid static Telegram CIDR"))
            .collect()
    })
}

pub fn overlaps_telegram(net: Ipv4Cidr) -> bool {
    telegram_subnets().iter().any(|&tg| net.overlaps(tg))
}

#[inline]
pub fn is_denied_asn(asn: u32) -> bool {
    DENY_ASN.contains(&asn)
}

#[inline]
pub fn is_shared_hosting_asn(asn: u32) -> bool {
    SHARED_HOSTING_ASN.contains(&asn)
}

#[inline]
pub fn is_allowed_asn(asn: u32) -> bool {
    ALLOW_ASN.contains(&asn)
}

#[inline]
pub fn is_public_asn(asn: u32) -> bool {
    asn > 0 && !(64_496..=65_551).contains(&asn) && !(4_200_000_000..=4_294_967_295).contains(&asn)
}

pub fn is_russian(asn: u32, country: &str, as_name: &str) -> bool {
    if is_allowed_asn(asn) || country == "RU" {
        return true;
    }
    as_name.trim_end().to_ascii_uppercase().ends_with(", RU")
}

pub fn has_local_suffix(domain: &str) -> bool {
    LOCAL_SUFFIXES.iter().any(|sfx| domain.ends_with(sfx))
}

pub fn repo_root() -> PathBuf {
    if let Ok(override_root) = std::env::var("AMNEZIA_ROUTE_SYNC_ROOT") {
        return PathBuf::from(override_root);
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

#[derive(Debug, Clone)]
pub struct RepoPaths {
    pub root: PathBuf,
    pub services_dir: PathBuf,
    pub prefixes_file: PathBuf,
    pub external_file: PathBuf,
    pub domain_ips_file: PathBuf,
    pub sources_file: PathBuf,
    pub asn_expand_file: PathBuf,
    pub dist_dir: PathBuf,
}

impl RepoPaths {
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            services_dir: root.join("data").join("services"),
            prefixes_file: root.join("data").join("prefixes.json"),
            external_file: root.join("data").join("external.json"),
            domain_ips_file: root.join("data").join("domain-ips.json"),
            sources_file: root.join("config").join("external-sources.json"),
            asn_expand_file: root.join("config").join("asn-expand.json"),
            dist_dir: root.join("dist"),
            root,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsnRow {
    pub start: u32,
    pub end: u32,
    pub asn: u32,
    pub country: String,
    pub as_name: String,
}

#[derive(Debug, Clone)]
pub struct AsnTable {
    rows: Vec<AsnRow>,
    pub announced: HashMap<u32, u64>,
}

impl AsnTable {
    pub fn from_rows(mut rows: Vec<AsnRow>) -> Result<Self> {
        rows.sort_by_key(|r| (r.start, r.end, r.asn));
        for pair in rows.windows(2) {
            if pair[0].end >= pair[1].start {
                return Err(AppError::Catalog(
                    "таблица IP→ASN содержит перекрывающиеся диапазоны".to_string(),
                ));
            }
        }
        let mut announced = HashMap::new();
        for row in &rows {
            let count = (row.end as u64) - (row.start as u64) + 1;
            *announced.entry(row.asn).or_insert(0) += count;
        }
        Ok(Self { rows, announced })
    }

    pub fn from_tsv(text: &str) -> Result<Self> {
        let mut rows = Vec::new();
        for line in text.lines() {
            let mut fields = line.split('\t');
            let (Some(f0), Some(f1), Some(f2), Some(f3), Some(f4)) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                continue;
            };
            let Ok(start_ip) = f0.parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(end_ip) = f1.parse::<Ipv4Addr>() else {
                continue;
            };
            let start = u32::from(start_ip);
            let end = u32::from(end_ip);
            if end < start || f2.is_empty() || !f2.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(asn) = f2.parse::<u32>() else {
                continue;
            };
            rows.push(AsnRow {
                start,
                end,
                asn,
                country: f3.trim().to_string(),
                as_name: f4.trim().to_string(),
            });
        }
        if rows.len() < 100_000 {
            return Err(AppError::Catalog(format!(
                "таблица IP→ASN подозрительно мала: {} строк",
                rows.len()
            )));
        }
        Self::from_rows(rows)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn lookup(&self, address: u32) -> Option<&AsnRow> {
        let idx = self.rows.partition_point(|r| r.start <= address);
        if idx == 0 {
            return None;
        }
        let row = &self.rows[idx - 1];
        if row.start <= address && address <= row.end && row.asn != 0 {
            Some(row)
        } else {
            None
        }
    }

    pub fn covering_rows(&self, network: Ipv4Cidr) -> Vec<&AsnRow> {
        let mut cursor = network.start() as u64;
        let end = network.end() as u64;
        let first_idx = self.rows.partition_point(|r| (r.start as u64) <= cursor);
        if first_idx == 0 {
            return Vec::new();
        }
        let mut index = first_idx - 1;
        let mut out = Vec::new();
        while cursor <= end {
            let Some(row) = self.rows.get(index) else {
                return Vec::new();
            };
            if !((row.start as u64) <= cursor && cursor <= (row.end as u64)) || row.asn == 0 {
                return Vec::new();
            }
            out.push(row);
            cursor = (row.end as u64) + 1;
            index += 1;
        }
        out
    }
}

pub fn unpack_asn_table(payload: &[u8]) -> Result<AsnTable> {
    if payload.len() > MAX_TABLE_UNPACKED_BYTES {
        return Err(AppError::Catalog(
            "таблица IP→ASN превышает лимит размера".to_string(),
        ));
    }
    let decoded_bytes = if payload.starts_with(&[0x1f, 0x8b]) {
        let mut gz = GzDecoder::new(payload).take((MAX_TABLE_UNPACKED_BYTES + 1) as u64);
        let mut buf = Vec::new();
        gz.read_to_end(&mut buf)?;
        if buf.len() > MAX_TABLE_UNPACKED_BYTES {
            return Err(AppError::Catalog(
                "распакованная таблица IP→ASN превышает лимит размера".to_string(),
            ));
        }
        Some(buf)
    } else {
        None
    };
    let slice = decoded_bytes.as_deref().unwrap_or(payload);
    let text = std::str::from_utf8(slice)
        .map_err(|e| AppError::Catalog(format!("таблица IP→ASN не в UTF-8: {e}")))?;
    AsnTable::from_tsv(text)
}

pub fn asn_table_url(sources_path: &Path) -> Result<String> {
    let raw = fs::read_to_string(sources_path).map_err(|e| {
        AppError::Catalog(format!(
            "{}: не читается ({e})",
            sources_path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
        ))
    })?;
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw)).map_err(|e| {
        AppError::Catalog(format!(
            "{}: не читается ({e})",
            sources_path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
        ))
    })?;
    doc.get("asn_table")
        .and_then(|t| t.get("url"))
        .and_then(|u| u.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            AppError::Catalog(format!(
                "{}: нет asn_table.url",
                sources_path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
            ))
        })
}

pub fn load_asn_table(url: &str, local: Option<&Path>) -> Result<AsnTable> {
    let payload = if let Some(path) = local {
        fs::read(path)?
    } else {
        http_get(url, MAX_TABLE_BYTES, 120)?
    };
    unpack_asn_table(&payload)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub id: String,
    pub title: String,
    pub tier: String,
    pub category: String,
    pub category_title: String,
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

fn hostname_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
            .expect("valid hostname regex")
    })
}

fn service_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9-]{2,40}$").expect("valid service id regex"))
}

pub fn normalize_hostname(value: &str, where_label: &str) -> Result<String> {
    let trimmed = value.trim().to_lowercase();
    let mut hostname = trimmed.trim_end_matches('.').to_string();
    if hostname.is_empty() {
        return Err(AppError::Catalog(format!(
            "{where_label}: некорректный домен {value:?}"
        )));
    }
    if !hostname_regex().is_match(&hostname) {
        hostname = idna::domain_to_ascii(&hostname).map_err(|_| {
            AppError::Catalog(format!("{where_label}: некорректный домен {value:?}"))
        })?;
        hostname.make_ascii_lowercase();
    }
    if !hostname_regex().is_match(&hostname) || hostname.len() > 253 {
        return Err(AppError::Catalog(format!(
            "{where_label}: некорректный домен {value:?}"
        )));
    }
    if hostname.parse::<IpAddr>().is_ok() {
        return Err(AppError::Catalog(format!(
            "{where_label}: {value:?} — это IP, его место в cidrs"
        )));
    }
    if hostname
        .rsplit('.')
        .next()
        .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(AppError::Catalog(format!(
            "{where_label}: некорректный домен {value:?}"
        )));
    }
    Ok(hostname)
}

pub fn is_strict_ascii_hostname(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || !value.contains('.') {
        return false;
    }
    if value
        .bytes()
        .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'))
    {
        return false;
    }
    if value.starts_with('.')
        || value.starts_with('-')
        || value.ends_with('.')
        || value.ends_with('-')
    {
        return false;
    }
    if value.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    if value
        .rsplit('.')
        .next()
        .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    })
}

pub fn load_catalog(directory: &Path) -> Result<Vec<Service>> {
    let entries = fs::read_dir(directory).map_err(|e| {
        AppError::Catalog(format!("каталог недоступен ({}): {e}", directory.display()))
    })?;
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|item| item.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    files.sort_by(|a, b| {
        let an = a.file_name().unwrap_or_default().to_string_lossy();
        let bn = b.file_name().unwrap_or_default().to_string_lossy();
        (an.len(), an.as_ref()).cmp(&(bn.len(), bn.as_ref()))
    });
    if files.is_empty() {
        return Err(AppError::Catalog(format!(
            "каталог пуст: {}",
            directory.display()
        )));
    }

    let mut services = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for path in files {
        let file_name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let raw = fs::read_to_string(&path)
            .map_err(|e| AppError::Catalog(format!("{file_name}: не читается ({e})")))?;
        let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))
            .map_err(|e| AppError::Catalog(format!("{file_name}: не читается ({e})")))?;

        let Some(obj) = doc.as_object() else {
            return Err(AppError::Catalog(format!(
                "{file_name}: ожидается объект с version=1"
            )));
        };
        if obj.get("version").and_then(|v| v.as_i64()) != Some(1) {
            return Err(AppError::Catalog(format!(
                "{file_name}: ожидается объект с version=1"
            )));
        }
        let (Some(category), Some(category_title)) = (
            obj.get("category").and_then(|v| v.as_str()),
            obj.get("title").and_then(|v| v.as_str()),
        ) else {
            return Err(AppError::Catalog(format!(
                "{file_name}: нет category/title"
            )));
        };
        let Some(service_entries) = obj.get("services").and_then(|v| v.as_array()) else {
            return Err(AppError::Catalog(format!(
                "{file_name}: пустой список services"
            )));
        };
        if service_entries.is_empty() {
            return Err(AppError::Catalog(format!(
                "{file_name}: пустой список services"
            )));
        }

        for entry_val in service_entries {
            let Some(entry) = entry_val.as_object() else {
                return Err(AppError::Catalog(format!(
                    "{file_name}: сервис должен быть объектом"
                )));
            };
            let service_id = entry.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if !service_id_regex().is_match(service_id) {
                return Err(AppError::Catalog(format!(
                    "{file_name}: некорректный id сервиса {service_id:?}"
                )));
            }
            if !seen_ids.insert(service_id.to_string()) {
                return Err(AppError::Catalog(format!(
                    "{file_name}: дублирующийся id сервиса {service_id}"
                )));
            }
            let where_label = format!("{file_name}:{service_id}");
            let Some(title) = entry
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(AppError::Catalog(format!("{where_label}: нет title")));
            };
            let Some(tier) = entry.get("tier").and_then(|v| v.as_str()) else {
                return Err(AppError::Catalog(format!(
                    "{where_label}: tier должен быть core или extended"
                )));
            };
            if !TIERS.contains(&tier) {
                return Err(AppError::Catalog(format!(
                    "{where_label}: tier должен быть core или extended"
                )));
            }
            let domains_val = match entry.get("domains") {
                None => &[][..],
                Some(v) => v.as_array().ok_or_else(|| {
                    AppError::Catalog(format!(
                        "{where_label}: domains и cidrs должны быть списками"
                    ))
                })?,
            };
            let cidrs_val = match entry.get("cidrs") {
                None => &[][..],
                Some(v) => v.as_array().ok_or_else(|| {
                    AppError::Catalog(format!(
                        "{where_label}: domains и cidrs должны быть списками"
                    ))
                })?,
            };
            if domains_val.is_empty() && cidrs_val.is_empty() {
                return Err(AppError::Catalog(format!(
                    "{where_label}: сервис без доменов и без CIDR"
                )));
            }

            let mut parsed_domains = BTreeSet::new();
            for d in domains_val {
                let s = d.as_str().ok_or_else(|| {
                    AppError::Catalog(format!("{where_label}: домен должен быть строкой"))
                })?;
                parsed_domains.insert(normalize_hostname(s, &where_label)?);
            }

            let mut parsed_cidrs = BTreeSet::new();
            for c in cidrs_val {
                let s = c.as_str().ok_or_else(|| {
                    AppError::Catalog(format!("{where_label}: CIDR должен быть строкой"))
                })?;
                parsed_cidrs.insert(parse_public_cidr(s, &where_label)?);
            }

            let notes = entry
                .get("notes")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            services.push(Service {
                id: service_id.to_string(),
                title: title.to_string(),
                tier: tier.to_string(),
                category: category.to_string(),
                category_title: category_title.to_string(),
                domains: parsed_domains.into_iter().collect(),
                cidrs: parsed_cidrs.into_iter().map(|c| c.to_string()).collect(),
                notes,
            });
        }
    }

    Ok(services)
}

pub fn catalog_domains(services: &[Service], tiers: &[&str]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for svc in services {
        if tiers.contains(&svc.tier.as_str()) {
            for d in &svc.domains {
                set.insert(d.clone());
            }
        }
    }
    set.into_iter().collect()
}

pub fn domain_owner(services: &[Service]) -> HashMap<String, Vec<String>> {
    let mut owners: HashMap<String, Vec<String>> = HashMap::new();
    for svc in services {
        for d in &svc.domains {
            owners.entry(d.clone()).or_default().push(svc.id.clone());
        }
    }
    owners
}

pub fn external_domain_parent(domain: &str, trusted: &BTreeSet<String>) -> Option<String> {
    if trusted.contains(domain) {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 3 {
        return None;
    }
    for idx in 1..(labels.len() - 1) {
        let parent = labels[idx..].join(".");
        if trusted.contains(&parent) {
            return Some(parent);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalDomainMeta {
    pub parent: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalRootMeta {
    pub sources: Vec<String>,
    pub asn: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub as_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cc: String,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
}

pub fn load_external_domains(
    services: &[Service],
    path: &Path,
) -> Result<BTreeMap<String, ExternalDomainMeta>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let raw = fs::read_to_string(path)
        .map_err(|e| AppError::Catalog(format!("{name}: не читается ({e})")))?;
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))
        .map_err(|e| AppError::Catalog(format!("{name}: не читается ({e})")))?;
    let Some(obj) = doc.as_object() else {
        return Err(AppError::Catalog(format!(
            "{name}: ожидается объект с version=1"
        )));
    };
    if obj.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err(AppError::Catalog(format!(
            "{name}: ожидается объект с version=1"
        )));
    }
    let entries_val = obj
        .get("domains")
        .cloned()
        .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
    let Some(entries) = entries_val.as_object() else {
        return Err(AppError::Catalog(format!(
            "{name}: неверный список внешних доменов или превышен лимит"
        )));
    };
    if entries.len() > MAX_EXTERNAL_DOMAINS {
        return Err(AppError::Catalog(format!(
            "{name}: неверный список внешних доменов или превышен лимит"
        )));
    }
    let trusted: BTreeSet<String> = catalog_domains(services, &TIERS).into_iter().collect();
    let mut out = BTreeMap::new();
    for (domain, meta_val) in entries {
        if normalize_hostname(domain, &name).ok().as_deref() != Some(domain.as_str()) {
            return Err(AppError::Catalog(format!(
                "{name}: некорректный внешний домен {domain:?}"
            )));
        }
        if trusted.contains(domain) {
            return Err(AppError::Catalog(format!(
                "{name}: {domain} уже покрыт каталогом"
            )));
        }
        let Some(meta) = meta_val.as_object() else {
            return Err(AppError::Catalog(format!(
                "{name}: некорректный внешний домен {domain:?}"
            )));
        };
        let parent = external_domain_parent(domain, &trusted);
        let declared_parent = meta.get("parent").and_then(|v| v.as_str());
        if parent.is_none() || parent.as_deref() != declared_parent {
            return Err(AppError::Catalog(format!(
                "{name}: {domain} не является поддоменом сервиса каталога"
            )));
        }
        let Some(sources_arr) = meta.get("sources").and_then(|v| v.as_array()) else {
            return Err(AppError::Catalog(format!(
                "{name}: нет источников домена {domain}"
            )));
        };
        let mut sources = Vec::with_capacity(sources_arr.len());
        for s in sources_arr {
            let Some(s_str) = s.as_str().filter(|v| !v.is_empty()) else {
                return Err(AppError::Catalog(format!(
                    "{name}: нет источников домена {domain}"
                )));
            };
            sources.push(s_str.to_string());
        }
        if sources.is_empty() {
            return Err(AppError::Catalog(format!(
                "{name}: нет источников домена {domain}"
            )));
        }
        out.insert(
            domain.clone(),
            ExternalDomainMeta {
                parent: parent.unwrap(),
                sources,
            },
        );
    }
    Ok(out)
}

pub fn load_external_roots(
    services: &[Service],
    path: &Path,
) -> Result<BTreeMap<String, ExternalRootMeta>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let raw = fs::read_to_string(path)
        .map_err(|e| AppError::Catalog(format!("{name}: не читается ({e})")))?;
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))
        .map_err(|e| AppError::Catalog(format!("{name}: не читается ({e})")))?;
    let Some(obj) = doc.as_object() else {
        return Err(AppError::Catalog(format!(
            "{name}: ожидается объект с version=1"
        )));
    };
    if obj.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err(AppError::Catalog(format!(
            "{name}: ожидается объект с version=1"
        )));
    }
    let entries_val = obj
        .get("roots")
        .cloned()
        .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
    let Some(entries) = entries_val.as_object() else {
        return Err(AppError::Catalog(format!(
            "{name}: неверный список корневых доменов или превышен лимит"
        )));
    };
    if entries.len() > MAX_EXTERNAL_ROOTS {
        return Err(AppError::Catalog(format!(
            "{name}: неверный список корневых доменов или превышен лимит"
        )));
    }
    let trusted: BTreeSet<String> = catalog_domains(services, &TIERS).into_iter().collect();
    let mut out = BTreeMap::new();
    for (domain, meta_val) in entries {
        if normalize_hostname(domain, &name).ok().as_deref() != Some(domain.as_str()) {
            return Err(AppError::Catalog(format!(
                "{name}: некорректный корневой домен {domain:?}"
            )));
        }
        if has_local_suffix(domain) {
            return Err(AppError::Catalog(format!(
                "{name}: {domain} — локальная зона"
            )));
        }
        if trusted.contains(domain) || external_domain_parent(domain, &trusted).is_some() {
            return Err(AppError::Catalog(format!(
                "{name}: {domain} уже покрыт каталогом"
            )));
        }
        let Some(meta) = meta_val.as_object() else {
            return Err(AppError::Catalog(format!(
                "{name}: некорректный корневой домен {domain:?}"
            )));
        };
        let Some(sources_arr) = meta.get("sources").and_then(|v| v.as_array()) else {
            return Err(AppError::Catalog(format!(
                "{name}: нет источников корня {domain}"
            )));
        };
        let mut sources = Vec::with_capacity(sources_arr.len());
        for s in sources_arr {
            let Some(s_str) = s.as_str().filter(|v| !v.is_empty()) else {
                return Err(AppError::Catalog(format!(
                    "{name}: нет источников корня {domain}"
                )));
            };
            sources.push(s_str.to_string());
        }
        if sources.is_empty() {
            return Err(AppError::Catalog(format!(
                "{name}: нет источников корня {domain}"
            )));
        }
        let Some(asns_arr) = meta.get("asn").and_then(|v| v.as_array()) else {
            return Err(AppError::Catalog(format!(
                "{name}: недопустимые ASN у корня {domain}"
            )));
        };
        let mut asns = Vec::with_capacity(asns_arr.len());
        for a in asns_arr {
            let Some(num) = a.as_u64().and_then(|n| u32::try_from(n).ok()) else {
                return Err(AppError::Catalog(format!(
                    "{name}: недопустимые ASN у корня {domain}"
                )));
            };
            if num == 0 || num == u32::MAX || is_denied_asn(num) {
                return Err(AppError::Catalog(format!(
                    "{name}: недопустимые ASN у корня {domain}"
                )));
            }
            asns.push(num);
        }
        if asns.is_empty() {
            return Err(AppError::Catalog(format!(
                "{name}: недопустимые ASN у корня {domain}"
            )));
        }
        out.insert(domain.clone(), ExternalRootMeta { sources, asn: asns });
    }
    Ok(out)
}

pub fn load_domain_ips(path: &Path) -> Result<BTreeMap<String, Vec<String>>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let raw = fs::read_to_string(path)
        .map_err(|e| AppError::Catalog(format!("{name}: не читается ({e})")))?;
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))
        .map_err(|e| AppError::Catalog(format!("{name}: не читается ({e})")))?;
    let Some(obj) = doc.as_object() else {
        return Err(AppError::Catalog(format!(
            "{name}: ожидается объект с version=1"
        )));
    };
    if obj.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err(AppError::Catalog(format!(
            "{name}: ожидается объект с version=1"
        )));
    }
    let Some(entries) = obj.get("domains").and_then(|v| v.as_object()) else {
        return Err(AppError::Catalog(format!("{name}: нет объекта domains")));
    };
    let mut result = BTreeMap::new();
    for (domain, addr_val) in entries {
        if normalize_hostname(domain, &name).ok().as_deref() != Some(domain.as_str()) {
            return Err(AppError::Catalog(format!(
                "{name}: некорректный домен {domain:?}"
            )));
        }
        let Some(arr) = addr_val.as_array() else {
            return Err(AppError::Catalog(format!(
                "{name}: {domain} — ожидается список до {MAX_DOMAIN_IPS} IP"
            )));
        };
        if arr.len() > MAX_DOMAIN_IPS {
            return Err(AppError::Catalog(format!(
                "{name}: {domain} — ожидается список до {MAX_DOMAIN_IPS} IP"
            )));
        }
        let mut parsed_ips = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(val_str) = item.as_str() else {
                return Err(AppError::Catalog(format!(
                    "{name}: {domain} — некорректный IPv4 {item:?}"
                )));
            };
            let ip = parse_canonical_ipv4(val_str).map_err(|_| {
                AppError::Catalog(format!("{name}: {domain} — некорректный IPv4 {val_str:?}"))
            })?;
            if !is_global_ipv4(ip) {
                return Err(AppError::Catalog(format!(
                    "{name}: {domain} — {val_str} не публичный IPv4"
                )));
            }
            parsed_ips.push(ip);
        }
        let unique: BTreeSet<Ipv4Addr> = parsed_ips.iter().copied().collect();
        if unique.len() != parsed_ips.len() {
            return Err(AppError::Catalog(format!(
                "{name}: {domain} — повторяющиеся IP"
            )));
        }
        result.insert(
            domain.clone(),
            unique.into_iter().map(|ip| ip.to_string()).collect(),
        );
    }
    Ok(result)
}

pub fn load_prefixes(path: &Path) -> Result<IndexMap<String, PrefixMeta>> {
    if !path.exists() {
        return Ok(IndexMap::new());
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let raw = fs::read_to_string(path)
        .map_err(|e| AppError::Catalog(format!("{name}: не читается ({e})")))?;
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))
        .map_err(|e| AppError::Catalog(format!("{name}: не читается ({e})")))?;
    let Some(obj) = doc.as_object() else {
        return Err(AppError::Catalog(format!(
            "{name}: ожидается объект с version=1"
        )));
    };
    if obj.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err(AppError::Catalog(format!(
            "{name}: ожидается объект с version=1"
        )));
    }
    let Some(prefixes) = obj.get("prefixes").and_then(|v| v.as_object()) else {
        return Err(AppError::Catalog(format!("{name}: нет объекта prefixes")));
    };
    let mut result = IndexMap::with_capacity(prefixes.len());
    for (cidr_str, meta_val) in prefixes {
        let net = parse_public_cidr(cidr_str, &name)?;
        if net.prefix < MIN_PREFIXLEN {
            return Err(AppError::Catalog(format!(
                "{name}: сеть {cidr_str} слишком широкая"
            )));
        }
        if !meta_val.is_object() {
            return Err(AppError::Catalog(format!(
                "{name}: метаданные {cidr_str} должны быть объектом"
            )));
        }
        let meta: PrefixMeta = serde_json::from_value(meta_val.clone())
            .map_err(|e| AppError::Catalog(format!("{name}: метаданные {cidr_str}: {e}")))?;
        result.insert(net.to_string(), meta);
    }
    Ok(result)
}

pub fn load_asn_expand(path: &Path) -> Result<BTreeMap<u32, String>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| AppError::Refresh(format!("config/asn-expand.json: не читается ({e})")))?;
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))
        .map_err(|e| AppError::Refresh(format!("config/asn-expand.json: не читается ({e})")))?;
    let Some(obj) = doc.as_object() else {
        return Err(AppError::Refresh(
            "config/asn-expand.json: ожидается объект с version=1".to_string(),
        ));
    };
    if obj.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err(AppError::Refresh(
            "config/asn-expand.json: ожидается объект с version=1".to_string(),
        ));
    }
    let Some(entries) = obj.get("asn").and_then(|v| v.as_object()) else {
        return Err(AppError::Refresh(
            "config/asn-expand.json: нет объекта asn".to_string(),
        ));
    };
    let mut out = BTreeMap::new();
    for (key, val) in entries {
        let Some(reason) = val.as_str() else {
            return Err(AppError::Refresh(format!(
                "config/asn-expand.json: некорректная запись {key:?}"
            )));
        };
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AppError::Refresh(format!(
                "config/asn-expand.json: некорректная запись {key:?}"
            )));
        }
        let asn: u32 = key.parse().map_err(|_| {
            AppError::Refresh(format!(
                "config/asn-expand.json: некорректная запись {key:?}"
            ))
        })?;
        if asn == 0 || asn == u32::MAX {
            return Err(AppError::Refresh(format!(
                "config/asn-expand.json: недопустимый зарезервированный AS{asn}"
            )));
        }
        if is_denied_asn(asn) {
            return Err(AppError::Refresh(format!(
                "AS{asn} в deny-листе, разворачивать нельзя"
            )));
        }
        if SHARED_HOSTING_ASN.contains(&asn) {
            return Err(AppError::Refresh(format!(
                "AS{asn} относится к shared-хостингу, разворачивать целиком нельзя"
            )));
        }
        out.insert(asn, reason.to_string());
    }
    Ok(out)
}

pub fn save_asn_expand(expand: &BTreeMap<u32, String>, path: &Path) -> Result<()> {
    let mut comment = "ASN, которые разворачиваем целиком через RIPEstat + сверяем с курируемыми лентами конкурентов: контентные платформы, российские облака, капчи, CDN, НСПК/СБП, банки и anti-DDoS крутят адреса балансировщиков, и одного резолва домена мало (плюс разворот схлопывает сотни разрозненных /32 в компактные подсети). Операторов связи (МТС, Ростелеком, МегаФон) сюда не добавляем — их адресное пространство огромно и не нужно.".to_string();
    if path.exists() {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(doc) = serde_json::from_str::<serde_json::Value>(strip_utf8_bom(&raw)) {
                if let Some(existing) = doc.get("comment").and_then(|c| c.as_str()) {
                    comment = existing.to_string();
                }
            }
        }
    }
    #[derive(Serialize)]
    struct AsnExpandDoc {
        version: u32,
        comment: String,
        asn: IndexMap<String, String>,
    }
    let mut asn_map = IndexMap::with_capacity(expand.len());
    for (asn, reason) in expand {
        asn_map.insert(asn.to_string(), reason.clone());
    }
    let doc = AsnExpandDoc {
        version: 1,
        comment,
        asn: asn_map,
    };
    atomic_write(path, &json_bytes(&doc)?)
}

pub fn run_catalog_check(root: &Path) -> Result<()> {
    let paths = RepoPaths::from_root(root);
    let services = load_catalog(&paths.services_dir)?;
    if paths.external_file.exists() {
        load_external_domains(&services, &paths.external_file)?;
        load_external_roots(&services, &paths.external_file)?;
    }
    if paths.asn_expand_file.exists() {
        load_asn_expand(&paths.asn_expand_file)?;
    }
    let domains = catalog_domains(&services, &TIERS);
    let manual_cidrs: usize = services.iter().map(|s| s.cidrs.len()).sum();
    println!(
        "OK: {} сервисов, {} доменов, {} ручных CIDR",
        services.len(),
        domains.len(),
        manual_cidrs
    );
    Ok(())
}
