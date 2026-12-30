use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use chrono::Local;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::catalog::{
    self, ExternalDomainMeta, ExternalRootMeta, PrefixMeta, RepoPaths, Service, TIERS,
};
use crate::error::{AppError, Result};
use crate::ipv4::{
    Ipv4Cidr, collapse_checked, invert_networks, parse_canonical_ipv4, parse_public_cidr,
};
use crate::util::{atomic_write, json_bytes, strip_utf8_bom};

pub const MAX_ENTRIES: usize = 4_000;
pub const MAX_FULL_ENTRIES: usize = 3_900;
pub const MIN_ENTRIES: usize = 300;
pub const MAX_ROUTES: usize = 1_500;
pub const MAX_EFFECTIVE_ROUTES: usize = 1_450;

pub const REPO_URL: &str = "https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling";

const CATEGORY_ICONS: &[(&str, &str)] = &[
    ("gov", "🏛️"),
    ("banks", "🏦"),
    ("market", "🛒"),
    ("vk", "💬"),
    ("yandex", "🔍"),
    ("media", "🎬"),
    ("travel", "🚆"),
    ("telecom", "📱"),
    ("delivery", "🚚"),
    ("health", "🏥"),
    ("edu", "🎓"),
    ("gaming", "🎮"),
    ("cloud", "☁️"),
    ("misc", "🧩"),
];

pub const DIST_HASHED_FILES: [&str; 7] = [
    "amnezia-ru-direct.json",
    "amnezia-ru-direct-lite.json",
    "amnezia-ru-direct-ip.json",
    "ru-direct-domains.txt",
    "ru-direct-ipv4.txt",
    "wg-allowed-ips.txt",
    "happ-ru-direct.json",
];

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub root: PathBuf,
    pub output_dir: Option<PathBuf>,
    pub personal: Option<PathBuf>,
    pub with_external: bool,
    pub no_ips: bool,
    pub domain_ips: Option<PathBuf>,
    pub built_date: Option<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteMetrics {
    pub candidates: usize,
    pub unique: usize,
    pub compacted: usize,
    pub redundant: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingSummary {
    pub full: RouteMetrics,
    pub lite: RouteMetrics,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub built: String,
    pub selection_policy: String,
    pub services: usize,
    pub core_services: usize,
    pub domains: usize,
    pub cidrs: usize,
    pub addresses: u64,
    pub entries: usize,
    pub lite_domains: usize,
    pub lite_cidrs: usize,
    pub lite_entries: usize,
    pub ip_entries: usize,
    pub routing: RoutingSummary,
    pub allowed_ips: usize,
    pub prefix_snapshot: usize,
    pub personal_domains: usize,
    pub personal_cidrs: usize,
    pub external_domains: usize,
    pub external_domains_dropped: usize,
    pub external_roots: usize,
    pub external_roots_dropped: usize,
    pub domains_with_ips: usize,
    pub lite_domains_with_ips: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<IndexMap<String, String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportEntry<'a> {
    pub hostname: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ips: Option<&'a [String]>,
    pub ip: &'a str,
}

#[derive(Debug, Clone, Serialize)]
struct HappProfile {
    #[serde(rename = "DirectSites")]
    direct_sites: Vec<String>,
    #[serde(rename = "DirectIp")]
    direct_ip: Vec<String>,
}

pub fn curated_prefixes(
    prefixes: &IndexMap<String, PrefixMeta>,
    reviewed_asns: &BTreeSet<u32>,
) -> IndexMap<String, PrefixMeta> {
    let mut out = IndexMap::new();
    for (cidr_str, meta) in prefixes {
        if meta.source == "external" || meta.cc != "RU" {
            continue;
        }
        let is_reviewed = meta.asn.is_some_and(|asn| reviewed_asns.contains(&asn));
        let is_host = Ipv4Cidr::parse_strict(cidr_str).is_ok_and(|c| c.prefix == 32);
        if is_reviewed || is_host {
            out.insert(cidr_str.clone(), meta.clone());
        }
    }
    out
}

pub fn snapshot_routes(
    domains: &[String],
    cidrs: &[String],
    ips: &BTreeMap<String, Vec<String>>,
    max_routes: usize,
) -> Result<Vec<String>> {
    let mut base_input = Vec::with_capacity(cidrs.len());
    for c in cidrs {
        base_input.push(Ipv4Cidr::parse_strict(c)?);
    }
    let base = crate::ipv4::collapse_cidrs_bounded(base_input, crate::ipv4::MIN_PREFIXLEN);

    let mut extra = Vec::new();
    for domain in domains {
        if let Some(domain_ips) = ips.get(domain) {
            for ip in domain_ips {
                extra.push(Ipv4Cidr::parse_strict(ip)?);
            }
        }
    }

    let mut all = Vec::with_capacity(base.len() + extra.len());
    all.extend_from_slice(&base);
    all.extend_from_slice(&extra);
    let collapsed = crate::ipv4::collapse_cidrs_bounded(all, crate::ipv4::MIN_PREFIXLEN);
    if collapsed.len() <= max_routes {
        return Ok(collapsed.into_iter().map(|n| n.to_string()).collect());
    }

    let mut kept = base;
    if kept.len() > max_routes {
        kept.truncate(max_routes);
        return Ok(kept.into_iter().map(|n| n.to_string()).collect());
    }
    let mut seen = HashSet::new();
    for net in extra {
        if !seen.insert(net) {
            continue;
        }
        let addr = net.start();
        if kept.iter().any(|n| n.start() <= addr && addr <= n.end()) {
            continue;
        }
        let mut candidate = kept.clone();
        candidate.push(net);
        let next = crate::ipv4::collapse_cidrs_bounded(candidate, crate::ipv4::MIN_PREFIXLEN);
        if next.len() <= max_routes {
            kept = next;
        }
    }
    Ok(kept.into_iter().map(|n| n.to_string()).collect())
}

pub fn import_entries<'a>(
    domains: &'a [String],
    cidrs: &'a [String],
    ips: Option<&'a BTreeMap<String, Vec<String>>>,
) -> Vec<ImportEntry<'a>> {
    static EMPTY: [String; 0] = [];
    let mut entries = Vec::with_capacity(domains.len() + cidrs.len());
    for domain in domains {
        match ips {
            None => entries.push(ImportEntry {
                hostname: domain.as_str(),
                ips: None,
                ip: "",
            }),
            Some(map) => {
                let slice = map.get(domain).map(Vec::as_slice).unwrap_or(&EMPTY);
                let first = slice.first().map(String::as_str).unwrap_or("");
                entries.push(ImportEntry {
                    hostname: domain.as_str(),
                    ips: Some(slice),
                    ip: first,
                });
            }
        }
    }
    for cidr in cidrs {
        entries.push(ImportEntry {
            hostname: cidr.as_str(),
            ips: None,
            ip: "",
        });
    }
    entries
}

pub fn rank_external_domains(entries: &BTreeMap<String, ExternalDomainMeta>) -> Vec<String> {
    let mut keys: Vec<String> = entries.keys().cloned().collect();
    keys.sort_by(|a, b| {
        let la = entries[a].sources.len();
        let lb = entries[b].sources.len();
        lb.cmp(&la).then_with(|| a.cmp(b))
    });
    keys
}

pub fn rank_external_roots(entries: &BTreeMap<String, ExternalRootMeta>) -> Vec<String> {
    let mut keys: Vec<String> = entries.keys().cloned().collect();
    keys.sort_by(|a, b| {
        let la = entries[a].sources.len();
        let lb = entries[b].sources.len();
        lb.cmp(&la).then_with(|| a.cmp(b))
    });
    keys
}

#[allow(clippy::type_complexity)]
pub fn fit_full_list(
    base_domains: &[String],
    cidrs: &[String],
    external_domains: &BTreeMap<String, ExternalDomainMeta>,
    roots: &BTreeMap<String, ExternalRootMeta>,
    limit: usize,
) -> Result<(Vec<String>, Vec<String>, Vec<String>, usize, usize)> {
    let mut present: BTreeSet<String> = base_domains.iter().cloned().collect();
    let base_total = present.len() + cidrs.len();
    if base_total > limit {
        return Err(AppError::Build(format!(
            "полный список без внешних доменов уже {base_total} записей — больше {limit}"
        )));
    }
    let mut room = limit - base_total;

    let subdomains: Vec<String> = rank_external_domains(external_domains)
        .into_iter()
        .filter(|d| !present.contains(d))
        .collect();
    let kept_subdomains: Vec<String> = subdomains.iter().take(room).cloned().collect();
    for d in &kept_subdomains {
        present.insert(d.clone());
    }
    room -= kept_subdomains.len();

    let candidates: Vec<String> = rank_external_roots(roots)
        .into_iter()
        .filter(|d| !present.contains(d))
        .collect();
    let kept_roots: Vec<String> = candidates.iter().take(room).cloned().collect();
    for d in &kept_roots {
        present.insert(d.clone());
    }

    let sub_dropped = subdomains.len() - kept_subdomains.len();
    let roots_dropped = candidates.len() - kept_roots.len();
    Ok((
        present.into_iter().collect(),
        kept_subdomains,
        kept_roots,
        sub_dropped,
        roots_dropped,
    ))
}

pub fn route_metrics(
    domains: &[String],
    cidrs: &[String],
    ips: &BTreeMap<String, Vec<String>>,
) -> Result<RouteMetrics> {
    let mut networks = Vec::with_capacity(cidrs.len() + domains.len());
    for c in cidrs {
        networks.push(Ipv4Cidr::parse_strict(c)?);
    }
    for domain in domains {
        if let Some(list) = ips.get(domain) {
            for ip in list {
                networks.push(Ipv4Cidr::parse_strict(ip)?);
            }
        }
    }
    let candidates = networks.len();
    let unique_set: HashSet<Ipv4Cidr> = networks.iter().copied().collect();
    let unique = unique_set.len();
    let compacted = crate::ipv4::collapse_cidrs_bounded(networks, crate::ipv4::MIN_PREFIXLEN).len();
    Ok(RouteMetrics {
        candidates,
        unique,
        compacted,
        redundant: candidates.saturating_sub(compacted),
    })
}

pub fn load_personal(path: &Path) -> Result<(Vec<String>, Vec<String>, Vec<Ipv4Addr>)> {
    let raw = fs::read_to_string(path)?;
    let doc: serde_json::Value = serde_json::from_str(strip_utf8_bom(&raw))?;
    let Some(obj) = doc.as_object() else {
        return Err(AppError::Build(format!(
            "{}: ожидается объект JSON",
            path.display()
        )));
    };
    let where_label = path.to_string_lossy();
    let mut domains = BTreeSet::new();
    if let Some(dom_val) = obj.get("domains") {
        let arr = dom_val.as_array().ok_or_else(|| {
            AppError::Build(format!("{where_label}: domains должен быть списком"))
        })?;
        for v in arr {
            let s = v.as_str().ok_or_else(|| {
                AppError::Build(format!("{where_label}: домен должен быть строкой"))
            })?;
            domains.insert(catalog::normalize_hostname(s, &where_label)?);
        }
    }
    let mut cidrs = BTreeSet::new();
    if let Some(cidr_val) = obj.get("cidrs") {
        let arr = cidr_val
            .as_array()
            .ok_or_else(|| AppError::Build(format!("{where_label}: cidrs должен быть списком")))?;
        for v in arr {
            let s = v.as_str().ok_or_else(|| {
                AppError::Build(format!("{where_label}: CIDR должен быть строкой"))
            })?;
            cidrs.insert(parse_public_cidr(s, &where_label)?);
        }
    }
    let mut protected = Vec::new();
    if let Some(prot_val) = obj.get("protected_ips") {
        let arr = prot_val.as_array().ok_or_else(|| {
            AppError::Build(format!("{where_label}: protected_ips должен быть списком"))
        })?;
        for v in arr {
            let s = v.as_str().ok_or_else(|| {
                AppError::Build(format!(
                    "{where_label}: protected_ips должен содержать строки"
                ))
            })?;
            protected.push(parse_canonical_ipv4(s)?);
        }
    }
    Ok((
        domains.into_iter().collect(),
        cidrs.into_iter().map(|c| c.to_string()).collect(),
        protected,
    ))
}

pub fn build_tier_lists(
    services: &[Service],
    prefixes: &IndexMap<String, PrefixMeta>,
    tiers: &[&str],
    extra_domains: &[String],
    extra_cidrs: &[String],
) -> Result<(Vec<String>, Vec<String>)> {
    let allowed_ids: BTreeSet<&str> = services
        .iter()
        .filter(|s| tiers.contains(&s.tier.as_str()))
        .map(|s| s.id.as_str())
        .collect();

    let mut domain_set: BTreeSet<String> = extra_domains.iter().cloned().collect();
    let mut networks: Vec<Ipv4Cidr> = Vec::new();

    for svc in services {
        if allowed_ids.contains(svc.id.as_str()) {
            for d in &svc.domains {
                domain_set.insert(d.clone());
            }
            for c in &svc.cidrs {
                networks.push(Ipv4Cidr::parse_strict(c)?);
            }
        }
    }

    let has_extended = tiers.contains(&"extended");
    for (cidr_str, meta) in prefixes {
        if meta.source == "external" {
            if has_extended {
                networks.push(Ipv4Cidr::parse_strict(cidr_str)?);
            }
            continue;
        }
        if meta.source == "asn"
            || meta.services.is_empty()
            || meta
                .services
                .iter()
                .any(|owner| allowed_ids.contains(owner.as_str()))
        {
            networks.push(Ipv4Cidr::parse_strict(cidr_str)?);
        }
    }

    for extra in extra_cidrs {
        networks.push(Ipv4Cidr::parse_strict(extra)?);
    }

    let collapsed = collapse_checked(networks)?;
    Ok((
        domain_set.into_iter().collect(),
        collapsed.into_iter().map(|c| c.to_string()).collect(),
    ))
}

pub fn guard_list(
    domains: &[String],
    cidrs: &[String],
    protected: &[Ipv4Addr],
    label: &str,
    limit: usize,
) -> Result<()> {
    let total = domains.len() + cidrs.len();
    let cap = limit.min(MAX_ENTRIES);
    if !(MIN_ENTRIES..=cap).contains(&total) {
        return Err(AppError::Build(format!(
            "{label}: {total} записей вне допустимого диапазона"
        )));
    }
    if cidrs.len() > MAX_ROUTES {
        return Err(AppError::Build(format!(
            "{label}: {} сетей — апдейтеры принимают не больше {MAX_ROUTES}. Сузь внешние источники (amnezia-route-sync import-external --limit)",
            cidrs.len()
        )));
    }
    let networks: Vec<Ipv4Cidr> = cidrs
        .iter()
        .map(|c| Ipv4Cidr::parse_strict(c))
        .collect::<Result<_>>()?;
    for &ip in protected {
        if networks.iter().any(|n| n.contains_addr(ip)) {
            return Err(AppError::Build(format!(
                "{label}: список накрывает защищённый IP {ip}"
            )));
        }
    }
    Ok(())
}

pub fn plural(value: usize, one: &str, few: &str, many: &str) -> String {
    let tail = value % 100;
    let word = if (11..=14).contains(&tail) {
        many
    } else if value % 10 == 1 {
        one
    } else if (2..=4).contains(&(value % 10)) {
        few
    } else {
        many
    };
    format!("{value} {word}")
}

pub fn spaced(value: u64) -> String {
    let s = value.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (s.len() - idx) % 3 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

fn category_rows(services: &[Service]) -> Vec<(&'static str, String, Vec<&Service>, usize)> {
    let mut grouped: IndexMap<&str, Vec<&Service>> = IndexMap::new();
    let mut titles: HashMap<&str, &str> = HashMap::new();
    for svc in services {
        grouped.entry(svc.category.as_str()).or_default().push(svc);
        titles
            .entry(svc.category.as_str())
            .or_insert(svc.category_title.as_str());
    }
    let mut order: Vec<&str> = Vec::new();
    for &(cat, _) in CATEGORY_ICONS {
        if grouped.contains_key(cat) {
            order.push(cat);
        }
    }
    for &cat in grouped.keys() {
        if !CATEGORY_ICONS.iter().any(|&(known, _)| known == cat) {
            order.push(cat);
        }
    }

    order
        .into_iter()
        .map(|cat| {
            let icon = CATEGORY_ICONS
                .iter()
                .find(|&&(k, _)| k == cat)
                .map(|&(_, ic)| ic)
                .unwrap_or("📁");
            let list = grouped.swap_remove(cat).unwrap_or_default();
            let uniq_domains: HashSet<&str> = list
                .iter()
                .flat_map(|s| s.domains.iter().map(String::as_str))
                .collect();
            (icon, titles[cat].to_string(), list, uniq_domains.len())
        })
        .collect()
}

pub fn render_release_notes(
    services: &[Service],
    manifest: &Manifest,
    sources: &HashMap<String, usize>,
) -> String {
    let catalog_domains_count: usize = services
        .iter()
        .flat_map(|s| s.domains.iter().map(String::as_str))
        .collect::<HashSet<_>>()
        .len();
    let in_catalog = manifest
        .domains
        .saturating_sub(manifest.external_domains + manifest.external_roots);

    let mut lines: Vec<String> = vec![
        format!("## 📊 RU Direct — сборка {}", manifest.built),
        String::new(),
        format!(
            "**{}** · **{}** · **{}** IPv4 · покрытие **{}** адресов",
            plural(manifest.services, "сервис", "сервиса", "сервисов"),
            plural(manifest.domains, "домен", "домена", "доменов"),
            plural(manifest.cidrs, "сеть", "сети", "сетей"),
            spaced(manifest.addresses)
        ),
        String::new(),
        "При включённом режиме исключений адреса из списка идут напрямую, остальной трафик — через VPN.".to_string(),
        String::new(),
        "### Установка скриптом на Windows и macOS".to_string(),
        String::new(),
        format!(
            "**Windows:** [install-windows.bat]({REPO_URL}/releases/latest/download/install-windows.bat). **macOS:** [install-macos.zip]({REPO_URL}/releases/latest/download/install-macos.zip), распакуйте и запустите `install-macos.command`."
        ),
        format!(
            "Скрипт проверяет список при установке и раз в неделю, в воскресенье в 12:00 по местному времени, сохраняя ручные записи. При работающей Amnezia применение изменённого списка откладывается без отключения VPN независимо от KillSwitch. Установка может завершиться успешно с отложенным применением; результат указан в выводе команды. Для своего сервера подписка Premium не нужна. [Пошаговая установка]({REPO_URL}#установка-скрипта-с-автообновлением)."
        ),
        String::new(),
        "### Состав файлов, которые используют скрипты".to_string(),
        String::new(),
        "| Файл | Записей | Доменов | Сетей IPv4 |".to_string(),
        "|---|---:|---:|---:|".to_string(),
        format!(
            "| **`amnezia-ru-direct.json`** — полный | {} | {} | {} |",
            manifest.entries, manifest.domains, manifest.cidrs
        ),
        format!(
            "| **`amnezia-ru-direct-ip.json`** — только сети | {} | — | {} |",
            manifest.ip_entries, manifest.ip_entries
        ),
        format!(
            "| `amnezia-ru-direct-lite.json` — ключевые сервисы | {} | {} | {} |",
            manifest.lite_entries, manifest.lite_domains, manifest.lite_cidrs
        ),
        format!(
            "| `wg-allowed-ips.txt` — строка `AllowedIPs` | {} | — | — |",
            plural(manifest.allowed_ips, "префикс", "префикса", "префиксов")
        ),
        String::new(),
        "## 📦 Что вошло".to_string(),
        String::new(),
        "| Категория | Сервисы | Доменов |".to_string(),
        "|---|---|---:|".to_string(),
    ];

    let rows = category_rows(services);
    for (icon, title, entries, domain_count) in &rows {
        let names = entries
            .iter()
            .map(|svc| {
                if svc.tier == "core" {
                    format!("**{}**", svc.title)
                } else {
                    svc.title.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" · ")
            .replace('|', "\\|");
        lines.push(format!("| {icon} **{title}** | {names} | {domain_count} |"));
    }

    lines.push(format!(
        "| **Итого: {}** | {}, из них {} ключевых | **{catalog_domains_count}** |",
        plural(rows.len(), "категория", "категории", "категорий"),
        plural(manifest.services, "сервис", "сервиса", "сервисов"),
        manifest.core_services
    ));
    lines.push(String::new());
    lines.push(
        "Жирным — ключевые сервисы: они входят и в полный список, и в lite. Итог по доменам — без повторов между категориями."
            .to_string(),
    );
    lines.push(String::new());

    if manifest.external_domains > 0 || manifest.external_roots > 0 {
        let mut dropped = Vec::new();
        if manifest.external_domains_dropped > 0 {
            dropped.push(plural(
                manifest.external_domains_dropped,
                "поддомен",
                "поддомена",
                "поддоменов",
            ));
        }
        if manifest.external_roots_dropped > 0 {
            dropped.push(plural(
                manifest.external_roots_dropped,
                "корневой домен",
                "корневых домена",
                "корневых доменов",
            ));
        }
        let suffix = if dropped.is_empty() {
            String::new()
        } else {
            format!(
                " Ещё {} не влезли в потолок {MAX_FULL_ENTRIES} записей.",
                dropped.join(" и ")
            )
        };
        lines.push(format!(
            "Доменов в полном списке — **{}**: {in_catalog} из каталога, **{}** новых поддоменов сервисов каталога и **{}** корневых доменов вне каталога из внешних списков — только тех, у которых все IPv4 российские. В lite внешние домены не входят.{suffix}",
            manifest.domains, manifest.external_domains, manifest.external_roots
        ));
        lines.push(String::new());
    }

    lines.extend([
        "## 🔗 Источники".to_string(),
        String::new(),
        "| Источник | Что даёт | В этой сборке |".to_string(),
        "|---|---|---:|".to_string(),
        format!(
            "| 📚 [Ручной каталог]({REPO_URL}/tree/master/data/services) | сервисы и их домены по категориям | {} · {} |",
            plural(manifest.services, "сервис", "сервиса", "сервисов"),
            plural(catalog_domains_count, "домен", "домена", "доменов")
        ),
    ]);

    if let Some(&dns_count) = sources.get("dns").filter(|&&v| v > 0) {
        lines.push(format!(
            "| 🔎 DNS каталога → BGP (Team Cymru) | анонсируемые сети, где сейчас живут домены сервисов | {} |",
            plural(dns_count, "префикс", "префикса", "префиксов")
        ));
    }
    if let Some(&asn_count) = sources.get("asn").filter(|&&v| v > 0) {
        lines.push(format!(
            "| 🛰️ ASN контентных площадок (RIPEstat) | все анонсы сетей VK, Яндекса, маркетплейсов, банков | {} |",
            plural(asn_count, "префикс", "префикса", "префиксов")
        ));
    }
    if let Some(&lists_count) = sources.get("lists").filter(|&&v| v > 0) {
        let label = format!(
            "🧩 Внешние списки — {}",
            plural(lists_count, "источник", "источника", "источников")
        );
        let ext_prefixes = sources.get("external").copied().unwrap_or(0);
        lines.push(format!(
            "| {label} | сети, прошедшие проверку по таблице IP→ASN | {} |",
            plural(ext_prefixes, "префикс", "префикса", "префиксов")
        ));
        lines.push(format!(
            "|  | новые поддомены сервисов каталога | {} |",
            plural(manifest.external_domains, "домен", "домена", "доменов")
        ));
        lines.push(format!(
            "|  | корневые домены, у которых все IPv4 российские | {} |",
            plural(manifest.external_roots, "домен", "домена", "доменов")
        ));
    }

    lines.extend([
        String::new(),
        format!(
            "Сети всех слоёв объединяются и схлопываются: префиксов в снимке BGP — {}, сетей IPv4 в полном списке — **{}**. Автоматический сбор отсекает зарубежные адреса и глобальные CDN; явно проверенные ручные исключения сервисов сохраняются. Что принято из каждого внешнего источника и почему остальное отсеяно — [data/external-report.md]({REPO_URL}/blob/master/data/external-report.md).",
            manifest.prefix_snapshot, manifest.cidrs
        ),
        String::new(),
        "<details>".to_string(),
        "<summary><b>📱 Ручной импорт на Android, iPhone, iPad и Linux — подробно</b></summary>".to_string(),
        String::new(),
        "### Сначала проверьте подключение".to_string(),
        String::new(),
        "**Amnezia Free: импорт этого JSON не включит раздельное туннелирование по IP.** Для этого сценария на серверах Amnezia нужна действующая подписка **Amnezia Premium**. Наши списки и скрипты не включают Premium и не снимают ограничение Free.".to_string(),
        String::new(),
        "**Свой сервер (Amnezia Self-hosted): Premium покупать не требуется**, но подключение должно поддерживать раздельное туннелирование по IP. Бесплатное приложение AmneziaVPN и подключение Amnezia Free — разные вещи. Основание: [инструкция Amnezia](https://docs.amnezia.org/ru/documentation/instructions/vpn-split-tunneling/) и [условия Self-hosted](https://amnezia.org/ru/self-hosted). Сверено 8 сентября 2026 года.".to_string(),
        String::new(),
        "### Какой файл качать".to_string(),
        String::new(),
        "| Файл | Кому нужен | Импорт в Amnezia |".to_string(),
        "|---|---|:---:|".to_string(),
        "| **`amnezia-ru-direct.json`** | источник Windows-скрипта: домены с IP + сети | ✅ |".to_string(),
        format!(
            "| **`amnezia-ru-direct-ip.json`** | Android, iPhone, iPad и Linux — ручной импорт: только готовые сети IPv4 ({}), не зависит от преобразования доменных записей в IP самим клиентом. Наш macOS-updater берёт его по умолчанию. Подходит и для Windows/Android | ✅ |",
            manifest.ip_entries
        ),
        format!(
            "| `amnezia-ru-direct-lite.json` | только ключевые сервисы: {} вместо {}, только самые популярные сервисы. Бери его, если список тормозит интерфейс Amnezia | ✅ |",
            plural(manifest.lite_entries, "запись", "записи", "записей"),
            manifest.entries
        ),
        "| `wg-allowed-ips.txt` | 🔧 клиент не умеет split tunneling — строка для конфига WireGuard/AmneziaWG | — |".to_string(),
        "| `ru-direct-domains.txt` | свои скрипты, AdGuard Home, dnsmasq | — |".to_string(),
        "| `ru-direct-ipv4.txt` | роутеры, ipset, свой роутинг | — |".to_string(),
        "| `happ-ru-direct.json` | профиль маршрутизации Happ | — |".to_string(),
        "| `manifest.json` | счётчики и SHA-256 | — |".to_string(),
        String::new(),
        "Остальные файлы для импорта в Amnezia **не нужны** — они для скриптов, Happ и роутеров.".to_string(),
        String::new(),
    ]);

    if manifest.domains_with_ips > 0 {
        lines.push(format!(
            "Доменные записи несут снимок IPv4 на день сборки (поля `ips` и `ip`): адреса есть у **{}** из {} доменов полного списка и у {} из {} в lite, проверенные адреса каталога, включая явно заданные /32 общих CDN. Amnezia при импорте домены не резолвит, поэтому без этого снимка доменная запись не дала бы маршрута в AmneziaWG и на мобильных клиентах. Адреса между сборками меняются; в полном списке для Windows их регулярно обновляет наш updater.",
            manifest.domains_with_ips,
            manifest.domains,
            manifest.lite_domains_with_ips,
            manifest.lite_domains
        ));
    } else {
        lines.push(
            "Один импорт доменов не обеспечивает обновление их IPv4. В полном списке для Windows текущие адреса регулярно заполняет наш updater."
                .to_string(),
        );
    }

    lines.extend([
        String::new(),
        format!(
            "`wg-allowed-ips.txt` — готовая строка `AllowedIPs` из {} префиксов: весь IPv4 минус российские сети и приватные диапазоны. Вставляется в секцию `[Peer]` конфига WireGuard или AmneziaWG вместо `0.0.0.0/0`. Нужны рабочий доступ к серверу и клиент с возможностью редактирования `AllowedIPs`. Для своего конфига Premium не требуется; этот файл не снимает ограничения подключения Amnezia Free.",
            manifest.allowed_ips
        ),
        String::new(),
        "### Как импортировать".to_string(),
        String::new(),
        "Сначала выберите совместимое подключение: Premium с активной подпиской или свой сервер. Убедитесь, что раздельное туннелирование сайтов доступно.".to_string(),
        String::new(),
        "AmneziaVPN → **Настройки → Раздельное туннелирование сайтов** → «Адреса из списка не должны открываться через VPN» → включить функцию → ⋮ → **Добавить импортированные сайты к существующим** → выбрать JSON → **переподключить VPN**. Пункт «Заменить список с сайтами» удаляет прежние записи; для сохранения своих записей его не используйте.".to_string(),
        String::new(),
        "На iPhone сначала сохрани файл в «Файлы» (Safari → «Загрузить»), потом выбирай его оттуда.".to_string(),
        String::new(),
        "Успешный импорт подтверждает чтение файла, а не работу маршрутов. Для проверки откройте [yandex.ru/internet](https://yandex.ru/internet): при применившемся исключении он покажет IP обычного интернет-подключения. Это проверка одного соединения. За пределами России список не создаёт российский IP.".to_string(),
        String::new(),
        "</details>".to_string(),
        String::new(),
        "---".to_string(),
        String::new(),
        "Не хочешь возиться с импортом — тот же роутинг в один тап есть у [MATRIX VPN](https://mtrxvpn.com/happ-ru-direct): профиль ставится по ссылке `happ://` и обновляется сам.".to_string(),
        String::new(),
    ]);

    lines.join("\n")
}

fn count_external_lists(path: &Path) -> usize {
    if !path.exists() {
        return 0;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return 0;
    };
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(strip_utf8_bom(&raw)) else {
        return 0;
    };
    doc.get("sources")
        .and_then(|s| s.as_object())
        .map(|m| m.len())
        .unwrap_or(0)
}

pub fn run_build(options: &BuildOptions) -> Result<Manifest> {
    let paths = RepoPaths::from_root(&options.root);
    let output_dir = options
        .output_dir
        .clone()
        .unwrap_or_else(|| paths.dist_dir.clone());
    let domain_ips_path = options
        .domain_ips
        .clone()
        .unwrap_or_else(|| paths.domain_ips_file.clone());

    let services = catalog::load_catalog(&paths.services_dir)?;
    let mut prefixes = catalog::load_prefixes(&paths.prefixes_file)?;
    if prefixes.is_empty() {
        return Err(AppError::Build(
            "нет data/prefixes.json — сначала запусти amnezia-route-sync refresh-prefixes"
                .to_string(),
        ));
    }

    let external_domains = if options.with_external {
        catalog::load_external_domains(&services, &paths.external_file)?
    } else {
        BTreeMap::new()
    };
    let external_roots = if options.with_external {
        catalog::load_external_roots(&services, &paths.external_file)?
    } else {
        BTreeMap::new()
    };

    if !options.with_external {
        let reviewed: BTreeSet<u32> = catalog::load_asn_expand(&paths.asn_expand_file)?
            .into_keys()
            .collect();
        prefixes = curated_prefixes(&prefixes, &reviewed);
    }

    if !options.no_ips && options.domain_ips.is_some() && !domain_ips_path.exists() {
        return Err(AppError::Build(format!(
            "указанный файл снимка DNS не найден: {}",
            domain_ips_path.display()
        )));
    }
    let domain_ips = if options.no_ips || !domain_ips_path.exists() {
        None
    } else {
        Some(catalog::load_domain_ips(&domain_ips_path)?)
    };

    let (personal_domains, personal_cidrs, protected) =
        if let Some(personal_path) = &options.personal {
            load_personal(personal_path)?
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };

    let (base_domains, raw_full_cidrs) = build_tier_lists(
        &services,
        &prefixes,
        &TIERS,
        &personal_domains,
        &personal_cidrs,
    )?;
    let (
        mut full_domains,
        mut kept_subdomains,
        mut kept_roots,
        mut subdomains_dropped,
        mut roots_dropped,
    ) = fit_full_list(
        &base_domains,
        &raw_full_cidrs,
        &external_domains,
        &external_roots,
        MAX_FULL_ENTRIES,
    )?;
    let (lite_domains, raw_lite_cidrs) = build_tier_lists(
        &services,
        &prefixes,
        &["core"],
        &personal_domains,
        &personal_cidrs,
    )?;

    let empty_ips = BTreeMap::new();
    let ips_ref = domain_ips.as_ref().unwrap_or(&empty_ips);

    let full_route_budget = if options.with_external {
        2_000
    } else {
        MAX_EFFECTIVE_ROUTES
    };
    let mut full_cidrs = snapshot_routes(
        &full_domains,
        &raw_full_cidrs,
        ips_ref,
        full_route_budget.min(MAX_ROUTES),
    )?;
    while full_domains.len() + full_cidrs.len() > MAX_FULL_ENTRIES
        && (!kept_roots.is_empty() || !kept_subdomains.is_empty())
    {
        let excess = (full_domains.len() + full_cidrs.len()) - MAX_FULL_ENTRIES;
        let trim_roots = excess.min(kept_roots.len());
        if trim_roots > 0 {
            kept_roots.truncate(kept_roots.len() - trim_roots);
            roots_dropped += trim_roots;
        }
        let rem_excess = excess - trim_roots;
        if rem_excess > 0 && !kept_subdomains.is_empty() {
            let trim_subs = rem_excess.min(kept_subdomains.len());
            kept_subdomains.truncate(kept_subdomains.len() - trim_subs);
            subdomains_dropped += trim_subs;
        }
        let mut rebuilt: BTreeSet<String> = base_domains.iter().cloned().collect();
        rebuilt.extend(kept_subdomains.iter().cloned());
        rebuilt.extend(kept_roots.iter().cloned());
        full_domains = rebuilt.into_iter().collect();
        full_cidrs = snapshot_routes(
            &full_domains,
            &raw_full_cidrs,
            ips_ref,
            full_route_budget.min(MAX_ROUTES),
        )?;
    }

    let lite_cidrs = snapshot_routes(
        &lite_domains,
        &raw_lite_cidrs,
        ips_ref,
        MAX_EFFECTIVE_ROUTES,
    )?;

    guard_list(
        &full_domains,
        &full_cidrs,
        &protected,
        "полный список",
        MAX_FULL_ENTRIES,
    )?;
    guard_list(
        &lite_domains,
        &lite_cidrs,
        &protected,
        "lite-список",
        MAX_ENTRIES,
    )?;
    if !protected.is_empty() {
        let prot_set: HashSet<String> = protected.iter().map(ToString::to_string).collect();
        for (label, doms) in [
            ("полный список", &full_domains),
            ("lite-список", &lite_domains),
        ] {
            for dom in doms {
                if let Some(d_ips) = ips_ref.get(dom) {
                    if let Some(hit) = d_ips.iter().find(|ip| prot_set.contains(*ip)) {
                        return Err(AppError::Build(format!(
                            "{label}: снимок DNS домена {dom} накрывает защищённый IP {hit}"
                        )));
                    }
                }
            }
        }
    }

    let full_entries = import_entries(&full_domains, &full_cidrs, domain_ips.as_ref());
    let lite_entries = import_entries(&lite_domains, &lite_cidrs, domain_ips.as_ref());
    let ip_entries = import_entries(&[], &full_cidrs, None);
    if !(crate::sync::MIN_ROUTES..=MAX_ROUTES).contains(&ip_entries.len()) {
        return Err(AppError::Build(format!(
            "ip-список: {} сетей вне допустимого диапазона {}..{MAX_ROUTES}",
            ip_entries.len(),
            crate::sync::MIN_ROUTES
        )));
    }

    let full_metrics = route_metrics(&full_domains, &full_cidrs, ips_ref)?;
    let lite_metrics = route_metrics(&lite_domains, &lite_cidrs, ips_ref)?;
    let route_limit = if options.with_external {
        2_000
    } else {
        MAX_EFFECTIVE_ROUTES
    };
    for (label, metrics) in [("full", &full_metrics), ("lite", &lite_metrics)] {
        if metrics.compacted > route_limit {
            return Err(AppError::Build(format!(
                "{label}: после DNS {} маршрутов, лимит {route_limit}",
                metrics.compacted
            )));
        }
    }

    let full_cidr_parsed: Vec<Ipv4Cidr> = full_cidrs
        .iter()
        .map(|c| Ipv4Cidr::parse_strict(c))
        .collect::<Result<_>>()?;
    let allowed_ips: Vec<String> = invert_networks(&full_cidr_parsed)
        .into_iter()
        .map(|c| c.to_string())
        .collect();

    let happ = HappProfile {
        direct_sites: full_domains.iter().map(|d| format!("domain:{d}")).collect(),
        direct_ip: full_cidrs.clone(),
    };

    let addresses: u64 = full_cidr_parsed.iter().map(|n| n.num_addresses()).sum();
    let built = options
        .built_date
        .clone()
        .unwrap_or_else(|| Local::now().format("%Y-%m-%d").to_string());

    let mut manifest = Manifest {
        built,
        selection_policy: if options.with_external {
            "experimental-external".to_string()
        } else {
            "reviewed-catalog".to_string()
        },
        services: services.len(),
        core_services: services.iter().filter(|s| s.tier == "core").count(),
        domains: full_domains.len(),
        cidrs: full_cidrs.len(),
        addresses,
        entries: full_entries.len(),
        lite_domains: lite_domains.len(),
        lite_cidrs: lite_cidrs.len(),
        lite_entries: lite_entries.len(),
        ip_entries: ip_entries.len(),
        routing: RoutingSummary {
            full: full_metrics,
            lite: lite_metrics,
        },
        allowed_ips: allowed_ips.len(),
        prefix_snapshot: prefixes.len(),
        personal_domains: personal_domains.len(),
        personal_cidrs: personal_cidrs.len(),
        external_domains: kept_subdomains.len(),
        external_domains_dropped: subdomains_dropped,
        external_roots: kept_roots.len(),
        external_roots_dropped: roots_dropped,
        domains_with_ips: full_domains
            .iter()
            .filter(|d| ips_ref.get(*d).is_some_and(|v| !v.is_empty()))
            .count(),
        lite_domains_with_ips: lite_domains
            .iter()
            .filter(|d| ips_ref.get(*d).is_some_and(|v| !v.is_empty()))
            .count(),
        sha256: None,
    };

    if options.dry_run {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        return Ok(manifest);
    }

    let mut outputs: IndexMap<&'static str, Vec<u8>> = IndexMap::new();
    outputs.insert("amnezia-ru-direct.json", json_bytes(&full_entries)?);
    outputs.insert("amnezia-ru-direct-lite.json", json_bytes(&lite_entries)?);
    outputs.insert("amnezia-ru-direct-ip.json", json_bytes(&ip_entries)?);
    outputs.insert(
        "ru-direct-domains.txt",
        format!("{}\n", full_domains.join("\n")).into_bytes(),
    );
    outputs.insert(
        "ru-direct-ipv4.txt",
        format!("{}\n", full_cidrs.join("\n")).into_bytes(),
    );
    outputs.insert(
        "wg-allowed-ips.txt",
        format!("AllowedIPs = {}\n", allowed_ips.join(", ")).into_bytes(),
    );
    outputs.insert("happ-ru-direct.json", json_bytes(&happ)?);

    let mut sha256_map = IndexMap::with_capacity(outputs.len());
    for (&name, payload) in &outputs {
        let digest = format!("{:x}", Sha256::digest(payload));
        sha256_map.insert(name.to_string(), digest);
    }
    manifest.sha256 = Some(sha256_map);
    outputs.insert("manifest.json", json_bytes(&manifest)?);

    let mut source_counts: HashMap<String, usize> = HashMap::new();
    for meta in prefixes.values() {
        *source_counts.entry(meta.source.clone()).or_insert(0) += 1;
    }
    source_counts.insert(
        "lists".to_string(),
        if options.with_external {
            count_external_lists(&paths.external_file)
        } else {
            0
        },
    );
    outputs.insert(
        "RELEASE_NOTES.md",
        render_release_notes(&services, &manifest, &source_counts).into_bytes(),
    );

    for (name, payload) in &outputs {
        atomic_write(&output_dir.join(name), payload)?;
    }

    println!(
        "собрано: {} записей ({} доменов + {} сетей), lite — {}",
        manifest.entries, manifest.domains, manifest.cidrs, manifest.lite_entries
    );
    if options.personal.is_some() {
        println!(
            "личный довесок: {} доменов, {} сетей",
            manifest.personal_domains, manifest.personal_cidrs
        );
    }

    Ok(manifest)
}

pub fn verify_dist(root: &Path) -> Result<()> {
    let paths = RepoPaths::from_root(root);
    let manifest_raw = fs::read_to_string(paths.dist_dir.join("manifest.json"))?;
    let committed_manifest: Manifest = serde_json::from_str(strip_utf8_bom(&manifest_raw))?;

    if committed_manifest.selection_policy != "reviewed-catalog" {
        return Err(AppError::Build(format!(
            "manifest.selection_policy должен быть reviewed-catalog, получено {}",
            committed_manifest.selection_policy
        )));
    }
    if committed_manifest.external_domains != 0 || committed_manifest.external_roots != 0 {
        return Err(AppError::Build(
            "manifest содержит ненулевые внешние домены/корни в релизной сборке".to_string(),
        ));
    }
    if committed_manifest.routing.full.compacted > MAX_EFFECTIVE_ROUTES {
        return Err(AppError::Build(format!(
            "routing.full.compacted ({}) превышает потолок {}",
            committed_manifest.routing.full.compacted, MAX_EFFECTIVE_ROUTES
        )));
    }

    let temp_dir = tempfile::tempdir()?;
    run_build(&BuildOptions {
        root: root.to_path_buf(),
        output_dir: Some(temp_dir.path().to_path_buf()),
        personal: None,
        with_external: false,
        no_ips: false,
        domain_ips: None,
        built_date: Some(committed_manifest.built.clone()),
        dry_run: false,
    })?;

    for name in DIST_HASHED_FILES {
        let committed = fs::read(paths.dist_dir.join(name))?;
        if committed.contains(&b'\r') {
            return Err(AppError::Build(format!(
                "dist/{name} содержит CRLF (\\r); артефакты dist должны храниться строго с LF"
            )));
        }
        let rebuilt = fs::read(temp_dir.path().join(name))?;
        if committed != rebuilt {
            return Err(AppError::Build(format!(
                "dist/{name} устарел или отличается от каталога — пересоберите amnezia-route-sync build"
            )));
        }
        if let Some(expected_hash) = committed_manifest.sha256.as_ref().and_then(|m| m.get(name)) {
            let actual_hash = format!("{:x}", Sha256::digest(&committed));
            if &actual_hash != expected_hash {
                return Err(AppError::Build(format!(
                    "SHA-256 dist/{name} ({actual_hash}) не совпадает с manifest.json ({expected_hash})"
                )));
            }
        } else {
            return Err(AppError::Build(format!(
                "manifest.json не содержит sha256 для {name}"
            )));
        }
    }

    for meta_file in ["manifest.json", "RELEASE_NOTES.md"] {
        let committed_meta = fs::read(paths.dist_dir.join(meta_file))?;
        if committed_meta.contains(&b'\r') {
            return Err(AppError::Build(format!(
                "dist/{meta_file} содержит CRLF (\\r); артефакты dist должны храниться строго с LF"
            )));
        }
        let rebuilt_meta = fs::read(temp_dir.path().join(meta_file))?;
        if committed_meta != rebuilt_meta {
            return Err(AppError::Build(format!(
                "dist/{meta_file} отличается от актуальной сборки — пересоберите amnezia-route-sync build"
            )));
        }
    }

    println!(
        "dist verified: OK ({} записей, {} маршрутов)",
        committed_manifest.entries, committed_manifest.routing.full.compacted
    );
    Ok(())
}
