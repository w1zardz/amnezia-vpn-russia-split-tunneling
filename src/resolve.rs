use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::Local;
use serde::Serialize;

use crate::catalog::{
    self, AsnRow, AsnTable, MAX_DOMAIN_IPS, RepoPaths, Service, TIERS, external_domain_parent,
    is_denied_asn, is_russian,
};
use crate::dns::{DnsAnswer, DnsStatus, WORKERS, resolve_many};
use crate::error::{AppError, Result};
use crate::ipv4::{Ipv4Cidr, is_global_ipv4};
use crate::util::{atomic_write, http_get, json_bytes, strip_utf8_bom};

pub const COMPETITOR_DOMAIN_IP_FEEDS: &[(&str, &str)] = &[
    (
        "lib4u-amnezia",
        "https://raw.githubusercontent.com/lib4u/amnezia-tunneling-ru/main/amnezia.json",
    ),
    (
        "kyoresuas-domains",
        "https://github.com/kyoresuas/ru-direct/releases/download/latest/ru-standard.amnezia-domains.json",
    ),
    (
        "egkodin-ru-sites",
        "https://raw.githubusercontent.com/egkodin/ru-split-amneziavpn/main/ru_sites.json",
    ),
    (
        "jirnobruh-amnezia",
        "https://raw.githubusercontent.com/jirnobruh/Split-Tunneling-Amnezia-for-Russia/master/amnezia_split_ru_full.json",
    ),
];

pub const MAX_COMPETITOR_JSON_BYTES: usize = 8_388_608;
pub const MIN_RESOLVED_SHARE: f64 = 0.6;

pub const ACCEPT: &str = "accept";
pub const NOT_PUBLIC: &str = "не публичный адрес";
pub const NO_ROW: &str = "адрес вне таблицы IP→ASN";
pub const GLOBAL_CDN: &str = "глобальный CDN или облако";
pub const FOREIGN: &str = "зарубежный адрес";
pub const REASON_ORDER: [&str; 4] = [GLOBAL_CDN, FOREIGN, NO_ROW, NOT_PUBLIC];

pub fn address_verdict<'a>(
    address: &str,
    table: &'a AsnTable,
) -> (&'static str, Option<&'a AsnRow>) {
    let Ok(parsed) = address.parse::<Ipv4Addr>() else {
        return (NOT_PUBLIC, None);
    };
    if !is_global_ipv4(parsed) {
        return (NOT_PUBLIC, None);
    }
    let Some(row) = table.lookup(u32::from(parsed)) else {
        return (NO_ROW, None);
    };
    if is_denied_asn(row.asn) {
        return (GLOBAL_CDN, Some(row));
    }
    if !is_russian(row.asn, &row.country, &row.as_name) {
        return (FOREIGN, Some(row));
    }
    (ACCEPT, Some(row))
}

pub fn ru_addresses(
    addresses: &[String],
    table: &AsnTable,
    manual_networks: &[Ipv4Cidr],
) -> Vec<String> {
    let mut accepted: BTreeSet<Ipv4Addr> = BTreeSet::new();
    for address in addresses {
        let Ok(ip) = address.parse::<Ipv4Addr>() else {
            continue;
        };
        let (verdict, _) = address_verdict(address, table);
        let allow = verdict == ACCEPT
            || ((verdict == FOREIGN || verdict == NO_ROW)
                && manual_networks.iter().any(|net| net.contains_addr(ip)))
            || (verdict == GLOBAL_CDN
                && manual_networks
                    .iter()
                    .any(|net| net.prefix == 32 && net.contains_addr(ip)));
        if allow {
            accepted.insert(ip);
        }
    }
    accepted
        .into_iter()
        .take(MAX_DOMAIN_IPS)
        .map(|ip| ip.to_string())
        .collect()
}

pub fn manual_domain_networks(services: &[Service]) -> Result<HashMap<String, Vec<Ipv4Cidr>>> {
    let mut out: HashMap<String, Vec<Ipv4Cidr>> = HashMap::new();
    for svc in services {
        let nets: Vec<Ipv4Cidr> = svc
            .cidrs
            .iter()
            .map(|c| Ipv4Cidr::parse_strict(c))
            .collect::<Result<_>>()?;
        for d in &svc.domains {
            out.entry(d.clone())
                .or_default()
                .extend(nets.iter().copied());
        }
    }
    Ok(out)
}

pub fn parse_competitor_domain_ips_json(
    text: &str,
    wanted: &BTreeSet<String>,
    collected: &mut HashMap<String, BTreeSet<Ipv4Addr>>,
) -> usize {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(strip_utf8_bom(text)) else {
        return 0;
    };
    let Some(arr) = doc.as_array() else {
        return 0;
    };
    let mut matched = 0usize;
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(raw_host) = obj.get("hostname").and_then(|v| v.as_str()) else {
            continue;
        };
        let host = raw_host.trim().to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        let target = if wanted.contains(host) {
            Some(host.to_string())
        } else {
            external_domain_parent(host, wanted)
        };
        let Some(target_domain) = target else {
            continue;
        };

        let mut raw_ips: Vec<&str> = Vec::new();
        if let Some(single) = obj.get("ip").and_then(|v| v.as_str()).map(str::trim) {
            if !single.is_empty() {
                raw_ips.push(single);
            }
        }
        if let Some(multi) = obj.get("ips").and_then(|v| v.as_array()) {
            for val in multi {
                if let Some(s) = val.as_str().map(str::trim) {
                    if !s.is_empty() {
                        raw_ips.push(s);
                    }
                }
            }
        }
        for candidate in raw_ips {
            if let Ok(ip) = candidate.parse::<Ipv4Addr>() {
                if is_global_ipv4(ip) {
                    collected
                        .entry(target_domain.clone())
                        .or_default()
                        .insert(ip);
                    matched += 1;
                }
            }
        }
    }
    matched
}

pub fn harvest_competitor_domain_ips<F>(
    wanted_domains: &[String],
    feeds: &[(&str, &str)],
    mut fetch_fn: F,
) -> HashMap<String, Vec<String>>
where
    F: FnMut(&str, usize, u64) -> Result<Vec<u8>>,
{
    let wanted: BTreeSet<String> = wanted_domains.iter().cloned().collect();
    if wanted.is_empty() {
        return HashMap::new();
    }
    let mut collected: HashMap<String, BTreeSet<Ipv4Addr>> = HashMap::new();
    for &(feed_id, url) in feeds {
        let payload = match fetch_fn(url, MAX_COMPETITOR_JSON_BYTES, 45) {
            Ok(bytes) => bytes,
            Err(err) => {
                eprintln!("ПРЕДУПРЕЖДЕНИЕ: доменная лента {feed_id} пропущена ({err})");
                continue;
            }
        };
        let text = String::from_utf8_lossy(&payload);
        let matched = parse_competitor_domain_ips_json(&text, &wanted, &mut collected);
        println!("доменная лента {feed_id}: найдено {matched} кандидатов IPv4 для каталога");
    }
    collected
        .into_iter()
        .map(|(host, ips)| (host, ips.into_iter().map(|ip| ip.to_string()).collect()))
        .collect()
}

pub fn merge_domain_pool(
    fresh: &[String],
    competitor: &[String],
    stale: &[String],
    table: &AsnTable,
    manual_networks: &[Ipv4Cidr],
) -> Vec<String> {
    let mut chosen: BTreeSet<Ipv4Addr> = BTreeSet::new();
    for group in [fresh, competitor, stale] {
        let validated = ru_addresses(group, table, manual_networks);
        for ip_str in validated {
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                chosen.insert(ip);
                if chosen.len() >= MAX_DOMAIN_IPS {
                    return chosen.into_iter().map(|a| a.to_string()).collect();
                }
            }
        }
    }
    chosen.into_iter().map(|a| a.to_string()).collect()
}

pub fn full_list_domains(
    services: &[Service],
    external_path: &Path,
    with_external: bool,
) -> Result<Vec<String>> {
    let base = catalog::catalog_domains(services, &TIERS);
    if !with_external {
        return Ok(base);
    }
    let mut all: BTreeSet<String> = base.into_iter().collect();
    for d in catalog::load_external_domains(services, external_path)?.into_keys() {
        all.insert(d);
    }
    for d in catalog::load_external_roots(services, external_path)?.into_keys() {
        all.insert(d);
    }
    Ok(all.into_iter().collect())
}

#[derive(Debug, Clone)]
pub struct ResolveOptions {
    pub root: PathBuf,
    pub output: Option<PathBuf>,
    pub asn_table: Option<PathBuf>,
    pub no_competitors: bool,
    pub with_external: bool,
    pub limit: Option<usize>,
    pub dry_run: bool,
}

pub fn apply_resolved_snapshot(
    domains: &[String],
    answers: &BTreeMap<String, DnsAnswer>,
    competitor_ips: &HashMap<String, Vec<String>>,
    previous: &BTreeMap<String, Vec<String>>,
    manual_networks: &HashMap<String, Vec<Ipv4Cidr>>,
    table: &AsnTable,
) -> Result<(BTreeMap<String, Vec<String>>, usize, usize)> {
    let resolved = domains
        .iter()
        .filter(|d| answers.get(*d).is_some_and(|a| !a.addresses.is_empty()))
        .count();

    if (resolved as f64) < (domains.len() as f64) * MIN_RESOLVED_SHARE {
        return Err(AppError::Resolve(format!(
            "свежие адреса получили меньше {:.0}% доменов — DNS режет запросы, прошлый снимок оставлен как есть",
            MIN_RESOLVED_SHARE * 100.0
        )));
    }

    let empty_vec: Vec<String> = Vec::new();
    let empty_nets: Vec<Ipv4Cidr> = Vec::new();
    let mut result = BTreeMap::new();
    let mut stale_count = 0usize;

    for domain in domains {
        let answer = answers.get(domain).cloned().unwrap_or_else(DnsAnswer::fail);
        let allowed_nets = manual_networks.get(domain).unwrap_or(&empty_nets);
        let comp = competitor_ips.get(domain).unwrap_or(&empty_vec);
        let prev = previous.get(domain).unwrap_or(&empty_vec);

        if answer.status == DnsStatus::Fail {
            let kept = merge_domain_pool(&[], comp, prev, table, allowed_nets);
            if !kept.is_empty() {
                result.insert(domain.clone(), kept);
                stale_count += 1;
            }
            continue;
        }
        if answer.status == DnsStatus::Empty && comp.is_empty() {
            continue;
        }
        let stale_input: &[String] = if answer.status == DnsStatus::Ok {
            prev
        } else {
            &[]
        };
        let accepted = merge_domain_pool(&answer.addresses, comp, stale_input, table, allowed_nets);
        if !accepted.is_empty() {
            result.insert(domain.clone(), accepted);
        }
    }

    if domains.len() >= 100 && !previous.is_empty() {
        let prev_in_scope = domains.iter().filter(|d| previous.contains_key(*d)).count();
        if prev_in_scope >= 50 && result.len() * 2 < prev_in_scope {
            return Err(AppError::Resolve(format!(
                "после фильтрации осталось лишь {} из {} ранее разрешённых доменов — прошлый снимок сохранён",
                result.len(),
                prev_in_scope
            )));
        }
    }

    Ok((result, resolved, stale_count))
}

pub fn run_resolve_domains(options: &ResolveOptions) -> Result<()> {
    if let Some(lim) = options.limit {
        if lim == 0 {
            return Err(AppError::Resolve(
                "--limit должен быть положительным".to_string(),
            ));
        }
    }
    let paths = RepoPaths::from_root(&options.root);
    let output = options
        .output
        .clone()
        .unwrap_or_else(|| paths.domain_ips_file.clone());

    let services = catalog::load_catalog(&paths.services_dir)?;
    let manual_networks = manual_domain_networks(&services)?;
    let all_domains = full_list_domains(&services, &paths.external_file, options.with_external)?;
    let mut domains = all_domains.clone();
    if let Some(lim) = options.limit {
        domains.truncate(lim);
    }

    let previous = match catalog::load_domain_ips(&output) {
        Ok(prev) => prev,
        Err(err) => {
            eprintln!("ПРЕДУПРЕЖДЕНИЕ: прошлый снимок не читается, начинаю с нуля ({err})");
            BTreeMap::new()
        }
    };

    let table_url = catalog::asn_table_url(&paths.sources_file)?;
    let table = catalog::load_asn_table(&table_url, options.asn_table.as_deref())?;
    println!(
        "доменов: {}; таблица IP→ASN: {} диапазонов",
        domains.len(),
        table.len()
    );

    let started = Instant::now();
    let answers = resolve_many(&domains, WORKERS)?;
    let competitor_ips = if !options.no_competitors && domains.len() >= 50 {
        harvest_competitor_domain_ips(&domains, COMPETITOR_DOMAIN_IP_FEEDS, http_get)
    } else {
        HashMap::new()
    };

    let (result, resolved, stale) = apply_resolved_snapshot(
        &domains,
        &answers,
        &competitor_ips,
        &previous,
        &manual_networks,
        &table,
    )?;
    println!(
        "свежие адреса: {resolved}/{} доменов за {:.0} с",
        domains.len(),
        started.elapsed().as_secs_f64()
    );
    let total_ips: usize = result.values().map(Vec::len).sum();
    println!(
        "с разрешёнными IPv4: {} доменов (из прошлого снимка {stale}); адресов {total_ips}",
        result.len()
    );

    if options.dry_run {
        return Ok(());
    }

    let mut final_domains = result;
    let mut final_total = domains.len();
    if options.limit.is_some() && options.output.is_none() && !previous.is_empty() {
        let processed: std::collections::HashSet<&str> =
            domains.iter().map(String::as_str).collect();
        let valid_all: std::collections::HashSet<&str> =
            all_domains.iter().map(String::as_str).collect();
        for (k, v) in &previous {
            if !processed.contains(k.as_str()) && valid_all.contains(k.as_str()) {
                final_domains.insert(k.clone(), v.clone());
            }
        }
        final_total = all_domains.len();
        println!(
            "частичный прогон (--limit): сохранены записи нетронутых доменов из прошлого снимка (итого {})",
            final_domains.len()
        );
    }

    #[derive(Serialize)]
    struct DomainIpsDoc {
        version: u32,
        updated: String,
        asn_table: String,
        resolved: usize,
        total: usize,
        domains: BTreeMap<String, Vec<String>>,
    }

    let doc = DomainIpsDoc {
        version: 1,
        updated: Local::now().format("%Y-%m-%d").to_string(),
        asn_table: table_url,
        resolved,
        total: final_total,
        domains: final_domains,
    };
    atomic_write(&output, &json_bytes(&doc)?)?;
    println!("записан {}", output.display());
    Ok(())
}
