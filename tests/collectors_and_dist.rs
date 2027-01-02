use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use chrono::DateTime;
use indexmap::IndexMap;

use amnezia_route_sync::audit::{analyze_attempts, analyze_lines, compare_state, run_privacy_scan};
use amnezia_route_sync::build::{
    BuildOptions, MAX_EFFECTIVE_ROUTES, MAX_FULL_ENTRIES, RouteMetrics, build_tier_lists,
    curated_prefixes, fit_full_list, guard_list, route_metrics, run_build, snapshot_routes,
    verify_dist,
};
use amnezia_route_sync::catalog::{
    self, AsnRow, AsnTable, ExternalDomainMeta, ExternalRootMeta, PrefixMeta, RepoPaths, Service,
    TIERS, external_domain_parent, has_local_suffix,
};
use amnezia_route_sync::dns::{DnsAnswer, DnsPacketError, build_query, parse_dns_response};
use amnezia_route_sync::external::{
    ACCEPT as EXT_ACCEPT, ExternalSource, ROOT_UNRESOLVED, classify, expand_v2fly, fetch_routebat,
    known_asns, parse_domains, parse_source, select_roots_with_answers, valid_routebat_path,
};
use amnezia_route_sync::ipv4::{Ipv4Cidr, NetworkIndex};
use amnezia_route_sync::refresh::{
    discover_competitor_asns, enforce_route_budget, harvest_competitor_prefixes,
    harvest_competitor_subdomains, load_external_prefixes, reviewed_ru_prefix,
};
use amnezia_route_sync::resolve::{
    ACCEPT as ADDR_ACCEPT, FOREIGN, GLOBAL_CDN, NO_ROW, NOT_PUBLIC, address_verdict,
    apply_resolved_snapshot, full_list_domains, harvest_competitor_domain_ips,
    manual_domain_networks, merge_domain_pool, ru_addresses,
};
use amnezia_route_sync::util::json_bytes;

fn asn_row(first: &str, last: &str, asn: u32, country: &str) -> AsnRow {
    AsnRow {
        start: u32::from(first.parse::<Ipv4Addr>().unwrap()),
        end: u32::from(last.parse::<Ipv4Addr>().unwrap()),
        asn,
        country: country.to_string(),
        as_name: "Test AS".to_string(),
    }
}

fn ru_table() -> AsnTable {
    AsnTable::from_rows(vec![
        asn_row("8.8.8.0", "8.8.8.255", 64502, "US"),
        asn_row("95.213.0.0", "95.213.255.255", 64501, "RU"),
        asn_row("104.16.0.0", "104.16.255.255", 13335, "RU"),
    ])
    .unwrap()
}

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn reviewed_cdn_host_does_not_whitelist_neighbours_or_broad_prefix() {
    let table =
        AsnTable::from_rows(vec![asn_row("104.26.13.0", "104.26.13.255", 13335, "US")]).unwrap();
    let addrs = vec!["104.26.13.47".to_string(), "104.26.13.48".to_string()];

    assert_eq!(
        ru_addresses(
            &addrs,
            &table,
            &[Ipv4Cidr::parse_strict("104.26.13.47/32").unwrap()]
        ),
        vec!["104.26.13.47".to_string()]
    );
    assert!(
        ru_addresses(
            &addrs,
            &table,
            &[Ipv4Cidr::parse_strict("104.26.13.0/24").unwrap()]
        )
        .is_empty()
    );
    assert!(
        ru_addresses(
            &["10.0.0.1".to_string()],
            &table,
            &[Ipv4Cidr::parse_strict("10.0.0.1/32").unwrap()]
        )
        .is_empty()
    );
}

#[test]
fn grand_and_rustore_download_routes_survive_missing_dns() {
    let paths = RepoPaths::from_root(repo_root());
    let services = catalog::load_catalog(&paths.services_dir).unwrap();
    let reviewed: BTreeSet<u32> = catalog::load_asn_expand(&paths.asn_expand_file)
        .unwrap()
        .into_keys()
        .collect();
    let prefixes = curated_prefixes(
        &catalog::load_prefixes(&paths.prefixes_file).unwrap(),
        &reviewed,
    );

    let required_ips: Vec<Ipv4Addr> = [
        "80.66.82.63",
        "80.66.82.71",
        "80.66.82.80",
        "80.66.82.81",
        "135.106.182.253",
        "87.251.65.29",
        "185.169.132.163",
        "90.156.232.47",
        "90.156.232.221",
        "95.163.58.192",
        "95.163.58.194",
        "95.163.58.213",
        "95.163.60.61",
        "95.163.60.63",
        "185.32.248.224",
        "185.180.201.126",
        "82.202.184.193",
        "185.201.2.7",
        "93.159.227.50",
        "157.22.187.220",
        "80.87.201.22",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect();

    for tiers in [&TIERS[..], &["core"][..]] {
        let (domains, cidrs) = build_tier_lists(&services, &prefixes, tiers, &[], &[]).unwrap();
        let dom_set: BTreeSet<&str> = domains.iter().map(String::as_str).collect();
        for idx in [1, 2, 3] {
            for zone in ["grnd.game", "grnd.gg"] {
                let host = format!("arena{idx}.{zone}");
                assert!(dom_set.contains(host.as_str()), "missing {host}");
            }
        }
        assert!(dom_set.contains("arena1005.grnd.gg"));
        for host in [
            "grand-mobile.servers4.pro",
            "grand-mobile-ru.servers4.pro",
            "grand-mobile2.servers4.pro",
            "test.cdngrand.com",
        ] {
            assert!(dom_set.contains(host), "missing {host} in {tiers:?}");
        }

        let nets: Vec<Ipv4Cidr> = cidrs
            .iter()
            .map(|c| Ipv4Cidr::parse_strict(c).unwrap())
            .collect();
        for addr in [
            "143.20.177.3",
            "66.90.90.92",
            "66.90.90.188",
            "104.26.12.47",
            "104.26.13.47",
            "172.67.74.127",
            "91.240.87.158",
        ] {
            let ip = addr.parse().unwrap();
            let routes: Vec<_> = nets.iter().filter(|n| n.contains_addr(ip)).collect();
            assert_eq!(routes.len(), 1, "coverage for {ip} in {tiers:?}");
            assert_eq!(routes[0].to_string(), format!("{addr}/32"));
        }
        for &ip in &required_ips {
            assert!(
                nets.iter().any(|n| n.contains_addr(ip)),
                "missing route coverage for {ip} in tiers {tiers:?}"
            );
        }
    }
}

#[test]
fn service_exports_exclude_telegram_global_dns_and_keep_vowifi_epdg() {
    let paths = RepoPaths::from_root(repo_root());
    let services = catalog::load_catalog(&paths.services_dir).unwrap();
    let reviewed: BTreeSet<u32> = catalog::load_asn_expand(&paths.asn_expand_file)
        .unwrap()
        .into_keys()
        .collect();
    let prefixes = curated_prefixes(
        &catalog::load_prefixes(&paths.prefixes_file).unwrap(),
        &reviewed,
    );
    let domain_ips = catalog::load_domain_ips(&paths.domain_ips_file).unwrap();

    let forbidden_raw = [
        "91.108.56.0/22",
        "91.108.4.0/22",
        "91.108.8.0/22",
        "91.108.16.0/22",
        "91.108.12.0/22",
        "149.154.160.0/20",
        "91.105.192.0/23",
        "91.108.20.0/22",
        "185.76.151.0/24",
        "1.1.1.1/32",
        "1.0.0.1/32",
        "8.8.8.8/32",
        "8.8.4.4/32",
        "9.9.9.9/32",
        "76.76.21.21/32",
    ];
    let forbidden: Vec<Ipv4Cidr> = forbidden_raw
        .iter()
        .map(|s| Ipv4Cidr::parse_strict(s).unwrap())
        .collect();

    for tiers in [&TIERS[..], &["core"][..]] {
        let (domains, cidrs) = build_tier_lists(&services, &prefixes, tiers, &[], &[]).unwrap();
        assert!(!domains.iter().any(|d| has_local_suffix(d)));
        let routes = snapshot_routes(&domains, &cidrs, &domain_ips, MAX_EFFECTIVE_ROUTES).unwrap();
        let nets: Vec<Ipv4Cidr> = routes
            .iter()
            .map(|c| Ipv4Cidr::parse_strict(c).unwrap())
            .collect();
        for &bad in &forbidden {
            assert!(
                !nets.iter().any(|n| n.overlaps(bad)),
                "forbidden subnet {bad} leaked into {tiers:?}"
            );
        }
    }

    let (core_domains, _) = build_tier_lists(&services, &prefixes, &["core"], &[], &[]).unwrap();
    for mnc in ["001", "002", "011", "020", "099"] {
        let host = format!("epdg.epc.mnc{mnc}.mcc250.pub.3gppnetwork.org");
        assert!(core_domains.contains(&host), "missing VoWiFi host {host}");
        assert!(
            domain_ips.get(&host).is_some_and(|ips| !ips.is_empty()),
            "missing snapshot IPs for {host}"
        );
    }
}

#[test]
fn curated_prefixes_and_snapshot_routes_preserve_isolation() {
    let manual = Service {
        id: "manual".to_string(),
        title: "Manual".to_string(),
        tier: "core".to_string(),
        category: "custom".to_string(),
        category_title: "Custom".to_string(),
        domains: vec!["custom.example".to_string()],
        cidrs: vec!["8.8.8.8/32".to_string()],
        notes: String::new(),
    };
    let mut raw_prefs = IndexMap::new();
    raw_prefs.insert(
        "8.8.8.0/24".to_string(),
        PrefixMeta {
            asn: Some(64501),
            as_name: String::new(),
            cc: "RU".to_string(),
            services: Vec::new(),
            source: "asn".to_string(),
            sources: Vec::new(),
        },
    );
    raw_prefs.insert(
        "8.8.9.0/24".to_string(),
        PrefixMeta {
            asn: Some(64501),
            as_name: String::new(),
            cc: "RU".to_string(),
            services: Vec::new(),
            source: "external".to_string(),
            sources: Vec::new(),
        },
    );
    raw_prefs.insert(
        "8.8.10.0/24".to_string(),
        PrefixMeta {
            asn: Some(64502),
            as_name: String::new(),
            cc: "RU".to_string(),
            services: Vec::new(),
            source: "dns".to_string(),
            sources: Vec::new(),
        },
    );
    raw_prefs.insert(
        "8.8.11.0/24".to_string(),
        PrefixMeta {
            asn: Some(64501),
            as_name: String::new(),
            cc: "US".to_string(),
            services: Vec::new(),
            source: "asn".to_string(),
            sources: Vec::new(),
        },
    );
    raw_prefs.insert(
        "8.8.12.1/32".to_string(),
        PrefixMeta {
            asn: Some(64502),
            as_name: String::new(),
            cc: "RU".to_string(),
            services: Vec::new(),
            source: "dns".to_string(),
            sources: Vec::new(),
        },
    );

    let curated = curated_prefixes(&raw_prefs, &BTreeSet::from([64501]));
    let keys: BTreeSet<String> = curated.keys().cloned().collect();
    assert_eq!(
        keys,
        BTreeSet::from(["8.8.8.0/24".to_string(), "8.8.12.1/32".to_string()])
    );

    let empty_curated = curated_prefixes(&raw_prefs, &BTreeSet::new());
    let (doms, rts) = build_tier_lists(&[manual], &IndexMap::new(), &TIERS, &[], &[]).unwrap();
    assert_eq!(doms, vec!["custom.example"]);
    assert_eq!(rts, vec!["8.8.8.8/32"]);
    assert!(empty_curated.contains_key("8.8.12.1/32"));

    let mut ips = BTreeMap::new();
    ips.insert(
        "bank.ru".to_string(),
        vec!["5.255.1.1".to_string(), "95.213.1.1".to_string()],
    );
    let snap = snapshot_routes(
        &["bank.ru".to_string()],
        &["5.255.0.0/16".to_string()],
        &ips,
        100,
    )
    .unwrap();
    assert_eq!(snap, vec!["5.255.0.0/16", "95.213.1.1/32"]);

    let mut m_ips = BTreeMap::new();
    m_ips.insert(
        "a.example".to_string(),
        vec!["5.255.1.1".to_string(), "1.1.1.0".to_string()],
    );
    m_ips.insert(
        "b.example".to_string(),
        vec!["1.1.1.0".to_string(), "1.1.1.1".to_string()],
    );
    let metrics = route_metrics(
        &["a.example".to_string(), "b.example".to_string()],
        &["5.255.0.0/16".to_string()],
        &m_ips,
    )
    .unwrap();
    assert_eq!(
        metrics,
        RouteMetrics {
            candidates: 5,
            unique: 4,
            compacted: 2,
            redundant: 3
        }
    );
}

#[test]
fn asn_table_network_index_and_competitor_harvesting_invariants() {
    let table = AsnTable::from_rows(vec![
        asn_row("8.8.8.0", "8.8.8.127", 64501, "RU"),
        asn_row("8.8.8.128", "8.8.8.255", 64501, "US"),
        asn_row("186.2.160.0", "186.2.160.255", 59692, "BZ"), // DDoS-Guard ALLOW_ASN
    ])
    .unwrap();
    assert!(!reviewed_ru_prefix("8.8.8.0/24", 64501, &table));
    assert!(reviewed_ru_prefix("8.8.8.0/25", 64501, &table));
    assert!(reviewed_ru_prefix("186.2.160.0/24", 59692, &table));
    assert_eq!(address_verdict("186.2.160.5", &table).0, ADDR_ACCEPT);

    // Overlapping ASN rows must fail
    assert!(
        AsnTable::from_rows(vec![
            asn_row("8.8.8.0", "8.8.8.127", 64501, "RU"),
            asn_row("8.8.8.100", "8.8.8.255", 64501, "RU"),
        ])
        .is_err()
    );

    let net = Ipv4Cidr::parse_strict("8.8.8.0/24").unwrap();
    let weight = HashMap::from([(64501u32, 1usize)]);
    let empty_exp = BTreeSet::new();

    // Foreign ASN in middle
    let t_foreign_mid = AsnTable::from_rows(vec![
        asn_row("8.8.8.0", "8.8.8.63", 64501, "RU"),
        asn_row("8.8.8.64", "8.8.8.127", 13335, "RU"),
        asn_row("8.8.8.128", "8.8.8.255", 64501, "RU"),
    ])
    .unwrap();
    assert_ne!(
        classify(net, &t_foreign_mid, &weight, &empty_exp).0,
        EXT_ACCEPT
    );

    // Unannounced hole
    let t_hole = AsnTable::from_rows(vec![
        asn_row("8.8.8.0", "8.8.8.63", 64501, "RU"),
        asn_row("8.8.8.128", "8.8.8.255", 64501, "RU"),
    ])
    .unwrap();
    assert_ne!(classify(net, &t_hole, &weight, &empty_exp).0, EXT_ACCEPT);

    // Contiguous same-owner RU ranges
    let t_contig = AsnTable::from_rows(vec![
        asn_row("8.8.8.0", "8.8.8.127", 64501, "RU"),
        asn_row("8.8.8.128", "8.8.8.255", 64501, "RU"),
    ])
    .unwrap();
    assert_eq!(classify(net, &t_contig, &weight, &empty_exp).0, EXT_ACCEPT);

    // Operator ASN (> 262_144 IPs) rejected unless in expand
    let t_isp =
        AsnTable::from_rows(vec![asn_row("8.0.0.0", "8.255.255.255", 64501, "RU")]).unwrap();
    assert_ne!(classify(net, &t_isp, &weight, &empty_exp).0, EXT_ACCEPT);

    // NetworkIndex adjacent prefixes
    let idx = NetworkIndex::new([
        Ipv4Cidr::parse_strict("8.8.8.0/25").unwrap(),
        Ipv4Cidr::parse_strict("8.8.8.128/25").unwrap(),
        Ipv4Cidr::parse_strict("9.9.9.0/24").unwrap(),
    ]);
    assert!(idx.contains(Ipv4Cidr::parse_strict("8.8.8.0/24").unwrap()));
    assert!(!idx.contains(Ipv4Cidr::parse_strict("8.8.8.0/23").unwrap()));
    assert!(idx.contains(Ipv4Cidr::parse_strict("9.9.9.128/25").unwrap()));
    assert!(!idx.contains(Ipv4Cidr::parse_strict("1.1.1.0/24").unwrap()));

    // External prefixes do not grant ASN trust
    let tmp = tempfile::tempdir().unwrap();
    let empty_expand = tmp.path().join("expand.json");
    fs::write(&empty_expand, r#"{"version":1,"asn":{}}"#).unwrap();
    let mut ext_prefs = IndexMap::new();
    ext_prefs.insert(
        "8.8.8.0/24".to_string(),
        PrefixMeta {
            asn: Some(64501),
            as_name: String::new(),
            cc: "RU".to_string(),
            services: Vec::new(),
            source: "external".to_string(),
            sources: Vec::new(),
        },
    );
    let (known_w, _) = known_asns(&ext_prefs, &empty_expand).unwrap();
    assert!(!known_w.contains_key(&64501));

    // Competitor prefix harvest
    let comp_table = AsnTable::from_rows(vec![
        asn_row("84.201.128.0", "84.201.191.255", 200350, "RU"),
        asn_row("95.213.0.0", "95.213.255.255", 49505, "RU"),
        asn_row("91.108.4.0", "91.108.7.255", 200350, "RU"),
        asn_row("8.8.8.0", "8.8.8.255", 15169, "US"),
    ])
    .unwrap();
    let feed_payload = b"84.201.151.0/24\n95.213.10.0/24\n91.108.4.0/22\n8.8.8.0/24\n".to_vec();
    let harvested = harvest_competitor_prefixes(
        &BTreeMap::from([(200350, "Yandex Cloud".to_string())]),
        &comp_table,
        &[("test-feed", "cidr", "https://example.com/feed.txt")],
        |_, _, _| Ok(feed_payload.clone()),
    );
    assert_eq!(
        harvested,
        BTreeMap::from([("84.201.151.0/24".to_string(), 200350)])
    );

    // Competitor ASN discovery (accepts small clean RU ASN, rejects Selectel & large ISP)
    let disc_table = AsnTable::from_rows(vec![
        asn_row("185.10.10.0", "185.10.10.255", 210999, "RU"),
        asn_row("95.213.0.0", "95.213.255.255", 49505, "RU"),
        asn_row("5.128.0.0", "5.131.255.255", 12389, "RU"),
    ])
    .unwrap();
    let kyo_json = br#"{"services":[
        {"name":"NewBank","asns":[{"asn":210999,"name":"NewBank AS"}]},
        {"name":"Hosting","asns":[{"asn":49505,"name":"Selectel"}]},
        {"name":"BigISP","asns":[{"asn":12389,"name":"Rostelecom"}]}
    ]}"#
    .to_vec();
    let found_asns = discover_competitor_asns(
        &BTreeMap::from([(13238, "Yandex".to_string())]),
        &disc_table,
        &[("test-kyo", "kyoresuas", "https://example.com/s.json")],
        |_, _, _| Ok(kyo_json.clone()),
        |_| Ok(vec!["185.10.10.0/24".to_string()]),
    );
    assert_eq!(
        found_asns,
        BTreeMap::from([(210999, "NewBank AS (автосбор)".to_string())])
    );

    // Competitor subdomain harvest
    let subs = harvest_competitor_subdomains(
        &["bank.ru".to_string()],
        &[("sub-feed", "domains", "https://example.com/d.txt")],
        |_, _, _| Ok(b"domain:api.bank.ru\nevil-bank.ru\nbank.ru\n".to_vec()),
    );
    assert_eq!(
        subs,
        BTreeMap::from([("api.bank.ru".to_string(), "bank.ru".to_string())])
    );

    // Enforce route budget
    let mut budget_prefs = IndexMap::new();
    for (k, src, asn) in [
        ("5.255.0.0/24", "asn", 13238),
        ("5.255.0.10/32", "dns", 13238),
        ("95.213.1.1/32", "dns", 49505),
        ("95.213.2.1/32", "dns", 49505),
    ] {
        budget_prefs.insert(
            k.to_string(),
            PrefixMeta {
                asn: Some(asn),
                as_name: String::new(),
                cc: "RU".to_string(),
                services: Vec::new(),
                source: src.to_string(),
                sources: Vec::new(),
            },
        );
    }
    let (kept, trimmed) = enforce_route_budget(&budget_prefs, &[], 2).unwrap();
    assert_eq!(trimmed, 1);
    assert!(kept.contains_key("5.255.0.0/24"));
    assert!(kept.contains_key("5.255.0.10/32"));
    assert_eq!(kept.keys().filter(|k| k.starts_with("95.213.")).count(), 1);
}

#[test]
fn v2fly_and_routebat_parsers_handle_cycles_explosions_masks_and_encodings() {
    let mut files = HashMap::new();
    files.insert(
        "alpha".to_string(),
        "include:beta\n# comment\ndomain:alpha.ru\nfull:login.alpha.ru @cn\nads.alpha.ru @ads\nregexp:^x\\.ru$\nkeyword:alpha\nbare-alpha.ru # tail\ninclude:gamma @ads\nru\n".to_string(),
    );
    files.insert(
        "beta".to_string(),
        "include:alpha\nbeta.ru &affiliation\next:foo:bar\n".to_string(),
    );
    let mut requested = Vec::new();
    let rules = expand_v2fly(&["alpha".to_string()], |names| {
        requested.push(names.to_vec());
        Ok(names
            .iter()
            .map(|n| (n.clone(), files[n].clone()))
            .collect())
    })
    .unwrap();
    let (_, mut doms) = parse_source(&rules.join("\n"), "v2fly").unwrap();
    doms.sort();
    assert_eq!(
        doms,
        vec!["alpha.ru", "bare-alpha.ru", "beta.ru", "login.alpha.ru"]
    );
    assert_eq!(
        requested,
        vec![vec!["alpha".to_string()], vec!["beta".to_string()]]
    );

    // Explosion > 200 files & path traversal include rejected
    assert!(
        expand_v2fly(&["n0".to_string()], |names| {
            Ok(names
                .iter()
                .map(|n| {
                    let next: usize = n[1..].parse().unwrap();
                    (n.clone(), format!("include:n{}", next + 1))
                })
                .collect())
        })
        .is_err()
    );
    assert!(
        expand_v2fly(&["a".to_string()], |names| {
            Ok(names
                .iter()
                .map(|n| (n.clone(), "include:../secret".to_string()))
                .collect())
        })
        .is_err()
    );

    // Routebat parsing
    let bat_text = [
        "@echo off",
        "rem route add 1.1.1.0 mask 255.255.255.0 0.0.0.0",
        ":: comment",
        "route add 87.240.128.0 mask 255.255.192.0 0.0.0.0",
        "route ADD 82.202.188.0 MASK 255.255.255.0 0.0.0.0\r",
        "  route -p add 5.188.150.7 mask 255.255.255.255 0.0.0.0 metric 5",
        "route add 10.0.0.0 mask 255.0.255.0 0.0.0.0",
        "route add 10.1.0.0 mask 0.0.0.255 0.0.0.0",
        "route add 10.2.0.0 mask 0.0.0.0 0.0.0.0",
        "route add 10.3.0.0 mask 255.255.300.0 0.0.0.0",
        "route add 999.1.1.0 mask 255.255.255.0 0.0.0.0",
        "route delete 9.9.9.0 mask 255.255.255.0",
        "echo route add 8.8.8.0 mask 255.255.255.0 0.0.0.0",
    ]
    .join("\n");
    let (nets, bat_doms) = parse_source(&bat_text, "routebat").unwrap();
    let net_strs: Vec<String> = nets.into_iter().map(|n| n.to_string()).collect();
    assert_eq!(
        net_strs,
        vec!["87.240.128.0/18", "82.202.188.0/24", "5.188.150.7/32"]
    );
    assert!(bat_doms.is_empty());

    // Routebat multi-file fetch with Cyrillic path & CP1251 comment bytes
    let src = ExternalSource {
        id: "rb".to_string(),
        url: "https://example.com/RU-RU/".to_string(),
        kind: "routebat".to_string(),
        note: String::new(),
        roots: false,
        optional: false,
        categories: Vec::new(),
        files: vec![
            "vk/vk.bat".to_string(),
            "vk/vk_domain".to_string(),
            "мвд.рф.bat".to_string(),
        ],
    };
    let fetched = fetch_routebat(&src, &|url, _| {
        if url.ends_with("vk/vk.bat") {
            Ok(b"@echo off\r\nroute add 87.240.128.0 mask 255.255.192.0 0.0.0.0\r\n".to_vec())
        } else if url.ends_with("vk/vk_domain") {
            Ok(
                "vk.com\r\n# comment\nm.vk.com\n*.userapi.com\nмвд.рф\n8.8.8.8\n"
                    .as_bytes()
                    .to_vec(),
            )
        } else if url.ends_with("%D0%BC%D0%B2%D0%B4.%D1%80%D1%84.bat") {
            let mut raw = b"rem \xcf\xf0\xe8\xe2\xe5\xf2\n".to_vec();
            raw.extend_from_slice(b"route add 82.202.190.0 mask 255.255.252.0 0.0.0.0\n");
            Ok(raw)
        } else {
            panic!("unexpected url: {url}");
        }
    })
    .unwrap();
    let (rb_nets, rb_doms) = parse_source(&fetched, "routebat").unwrap();
    assert_eq!(
        rb_nets
            .into_iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>(),
        vec!["87.240.128.0/18", "82.202.188.0/22"]
    );
    assert_eq!(
        rb_doms,
        vec!["vk.com", "m.vk.com", "userapi.com", "xn--b1aew.xn--p1ai"]
    );

    for bad in [
        "../secret.bat",
        "vk/list.txt",
        "/abs.bat",
        "a//b.bat",
        "a\\b.bat",
    ] {
        assert!(!valid_routebat_path(bad));
    }
    assert!(valid_routebat_path("wildberries/wildberries_domain"));

    // Plain domain rules & Amnezia JSON external source
    assert_eq!(
        parse_domains(
            "# comment\ndomain:api.example.ru\nfull:login.example.ru\n*.img.example.ru\nregexp:.*\ninclude:category-ru\n8.8.8.8"
        ),
        vec!["api.example.ru", "login.example.ru", "img.example.ru"]
    );
    let (am_nets, am_doms) = parse_source(
        r#"[{"hostname":"example.ru","ip":"8.8.8.8","ips":["9.9.9.9","::1"]},{"hostname":"1.1.1.0/24"}]"#,
        "amnezia",
    )
    .unwrap();
    assert_eq!(am_doms, vec!["example.ru"]);
    assert_eq!(
        am_nets
            .into_iter()
            .map(|n| n.to_string())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "8.8.8.8/32".to_string(),
            "9.9.9.9/32".to_string(),
            "1.1.1.0/24".to_string()
        ])
    );

    // Foreign external snapshot rejected
    let tmp = tempfile::tempdir().unwrap();
    let bad_ext = tmp.path().join("external.json");
    fs::write(
        &bad_ext,
        r#"{"version":1,"prefixes":{"8.8.8.0/24":{"asn":64501,"cc":"US","as_name":"Test"}}}"#,
    )
    .unwrap();
    assert!(load_external_prefixes(&bad_ext).is_err());

    // Exact parent boundary
    let trusted = BTreeSet::from(["example.ru".to_string()]);
    assert_eq!(
        external_domain_parent("api.example.ru", &trusted),
        Some("example.ru".to_string())
    );
    for v in ["example.ru", "evil-example.ru", "example.ru.evil.com", "ru"] {
        assert_eq!(external_domain_parent(v, &trusted), None);
    }
}

#[test]
fn rfc1035_dns_parser_and_domain_resolution_snapshots() {
    let question = &build_query("www.example.ru", 0x1234).unwrap()[12..];
    let cname = b"\x03cdn\xc0\x10";
    let target = (12 + question.len() + 12) as u16;

    let mut pkt = Vec::new();
    for h in [0x1234u16, 0x8180, 1, 3, 0, 0] {
        pkt.extend_from_slice(&h.to_be_bytes());
    }
    pkt.extend_from_slice(question);
    // Answer 1: CNAME www.example.ru -> cdn.example.ru
    pkt.extend_from_slice(b"\xc0\x0c");
    pkt.extend_from_slice(&5u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&60u32.to_be_bytes());
    pkt.extend_from_slice(&(cname.len() as u16).to_be_bytes());
    pkt.extend_from_slice(cname);
    // Answer 2: A cdn.example.ru -> 95.213.1.1
    pkt.extend_from_slice(&(0xC000u16 | target).to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&60u32.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&[95, 213, 1, 1]);
    // Answer 3: unrelated owner evil.ru -> 8.8.8.8 (must be ignored!)
    pkt.extend_from_slice(b"\x04evil\x02ru\x00");
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&60u32.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&[8, 8, 8, 8]);

    assert_eq!(
        parse_dns_response(&pkt, 0x1234, "www.example.ru").unwrap(),
        (0, vec!["95.213.1.1".to_string()])
    );

    // Out-of-order Answer section: A record appears BEFORE the CNAME pointing to it
    let mut ooo_pkt = Vec::new();
    for h in [0x4321u16, 0x8180, 1, 3, 0, 0] {
        ooo_pkt.extend_from_slice(&h.to_be_bytes());
    }
    ooo_pkt.extend_from_slice(question);
    // Answer 1: A cdn.example.ru -> 95.213.2.2
    ooo_pkt.extend_from_slice(b"\x03cdn\x07example\x02ru\x00");
    ooo_pkt.extend_from_slice(&1u16.to_be_bytes());
    ooo_pkt.extend_from_slice(&1u16.to_be_bytes());
    ooo_pkt.extend_from_slice(&60u32.to_be_bytes());
    ooo_pkt.extend_from_slice(&4u16.to_be_bytes());
    ooo_pkt.extend_from_slice(&[95, 213, 2, 2]);
    // Answer 2: CNAME www.example.ru -> cdn.example.ru
    let cname_full = b"\x03cdn\x07example\x02ru\x00";
    ooo_pkt.extend_from_slice(b"\xc0\x0c");
    ooo_pkt.extend_from_slice(&5u16.to_be_bytes());
    ooo_pkt.extend_from_slice(&1u16.to_be_bytes());
    ooo_pkt.extend_from_slice(&60u32.to_be_bytes());
    ooo_pkt.extend_from_slice(&(cname_full.len() as u16).to_be_bytes());
    ooo_pkt.extend_from_slice(cname_full);
    // Answer 3: unrelated A evil.ru -> 8.8.4.4 (still ignored!)
    ooo_pkt.extend_from_slice(b"\x04evil\x02ru\x00");
    ooo_pkt.extend_from_slice(&1u16.to_be_bytes());
    ooo_pkt.extend_from_slice(&1u16.to_be_bytes());
    ooo_pkt.extend_from_slice(&60u32.to_be_bytes());
    ooo_pkt.extend_from_slice(&4u16.to_be_bytes());
    ooo_pkt.extend_from_slice(&[8, 8, 4, 4]);
    assert_eq!(
        parse_dns_response(&ooo_pkt, 0x4321, "www.example.ru").unwrap(),
        (0, vec!["95.213.2.2".to_string()])
    );

    // Overlong >253-char domain name in build_query must fail with Malformed
    let long_domain = format!(
        "{}.{}.{}.{}.example.ru",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63)
    );
    assert!(matches!(
        build_query(&long_domain, 1),
        Err(DnsPacketError::Malformed(_))
    ));

    // NXDOMAIN, ID mismatch, TC truncation, and self-pointer loop
    let q2 = &build_query("example.ru", 7).unwrap()[12..];
    let make_hdr = |id: u16, flags: u16, an: u16| -> Vec<u8> {
        let mut b = Vec::new();
        for h in [id, flags, 1, an, 0, 0] {
            b.extend_from_slice(&h.to_be_bytes());
        }
        b.extend_from_slice(q2);
        b
    };
    assert_eq!(
        parse_dns_response(&make_hdr(7, 0x8183, 0), 7, "example.ru").unwrap(),
        (3, Vec::new())
    );
    assert!(matches!(
        parse_dns_response(&make_hdr(8, 0x8180, 0), 7, "example.ru"),
        Err(DnsPacketError::Mismatch(_))
    ));
    assert!(matches!(
        parse_dns_response(&make_hdr(7, 0x8380, 0), 7, "example.ru"),
        Err(DnsPacketError::Malformed(_))
    ));

    let mut loop_pkt = make_hdr(7, 0x8180, 1);
    let self_ptr = 0xC000u16 | (loop_pkt.len() as u16);
    loop_pkt.extend_from_slice(&self_ptr.to_be_bytes());
    loop_pkt.extend_from_slice(&1u16.to_be_bytes());
    loop_pkt.extend_from_slice(&1u16.to_be_bytes());
    loop_pkt.extend_from_slice(&60u32.to_be_bytes());
    loop_pkt.extend_from_slice(&4u16.to_be_bytes());
    loop_pkt.extend_from_slice(&[0, 0, 0, 0]);
    assert!(matches!(
        parse_dns_response(&loop_pkt, 7, "example.ru"),
        Err(DnsPacketError::Malformed(_))
    ));

    // Verdicts & domain pool merging
    let tbl = ru_table();
    assert_eq!(address_verdict("95.213.0.1", &tbl).0, ADDR_ACCEPT);
    assert_eq!(address_verdict("104.16.0.1", &tbl).0, GLOBAL_CDN);
    assert_eq!(address_verdict("8.8.8.8", &tbl).0, FOREIGN);
    assert_eq!(address_verdict("10.0.0.1", &tbl).0, NOT_PUBLIC);
    assert_eq!(address_verdict("1.1.1.1", &tbl).0, NO_ROW);

    let comp = harvest_competitor_domain_ips(
        &["bank.ru".to_string()],
        &[("test", "https://example.com/a.json")],
        |_, _, _| {
            Ok(
                br#"[{"hostname":"sub.bank.ru","ips":["95.213.0.2","8.8.8.8"]},{"hostname":"other.ru","ip":"95.213.0.99"}]"#
                    .to_vec(),
            )
        },
    );
    assert_eq!(
        comp.get("bank.ru").unwrap(),
        &vec!["8.8.8.8".to_string(), "95.213.0.2".to_string()]
    );
    let merged = merge_domain_pool(
        &["95.213.0.1".to_string()],
        &comp["bank.ru"],
        &["95.213.0.3".to_string(), "8.8.8.8".to_string()],
        &tbl,
        &[],
    );
    assert_eq!(merged, vec!["95.213.0.1", "95.213.0.2", "95.213.0.3"]);

    // Snapshot keeps stale on Fail, drops stale on Empty, and refuses throttled (<60%) run
    let doms: Vec<String> = ["a.ru", "b.ru", "c.ru", "d.ru", "e.ru"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let answers = BTreeMap::from([
        (
            "a.ru".to_string(),
            DnsAnswer::ok(vec!["95.213.0.1".to_string(), "8.8.8.8".to_string()]),
        ),
        ("b.ru".to_string(), DnsAnswer::fail()),
        ("c.ru".to_string(), DnsAnswer::empty()),
        (
            "d.ru".to_string(),
            DnsAnswer::ok(vec!["104.16.0.1".to_string()]),
        ),
        (
            "e.ru".to_string(),
            DnsAnswer::ok(vec!["95.213.0.7".to_string()]),
        ),
    ]);
    let prev = BTreeMap::from([
        ("b.ru".to_string(), vec!["95.213.0.5".to_string()]),
        ("c.ru".to_string(), vec!["95.213.0.6".to_string()]),
    ]);
    let (res, resolved_cnt, stale_cnt) = apply_resolved_snapshot(
        &doms,
        &answers,
        &HashMap::new(),
        &prev,
        &HashMap::new(),
        &tbl,
    )
    .unwrap();
    assert_eq!((resolved_cnt, stale_cnt), (3, 1));
    assert_eq!(
        res,
        BTreeMap::from([
            ("a.ru".to_string(), vec!["95.213.0.1".to_string()]),
            ("b.ru".to_string(), vec!["95.213.0.5".to_string()]),
            ("e.ru".to_string(), vec!["95.213.0.7".to_string()]),
        ])
    );

    let throttled: BTreeMap<String, DnsAnswer> = doms
        .iter()
        .map(|d| (d.clone(), DnsAnswer::fail()))
        .collect();
    assert!(
        apply_resolved_snapshot(
            &doms,
            &throttled,
            &HashMap::new(),
            &prev,
            &HashMap::new(),
            &tbl,
        )
        .is_err()
    );

    // Own reviewed service networks allow own non-CDN IPs only
    let game_svc = vec![Service {
        id: "game".to_string(),
        title: "Game".to_string(),
        tier: "core".to_string(),
        category: "gaming".to_string(),
        category_title: "Gaming".to_string(),
        domains: vec![
            "s1.game.ru".to_string(),
            "s2.game.ru".to_string(),
            "s3.game.ru".to_string(),
            "api.game.ru".to_string(),
        ],
        cidrs: vec!["8.8.8.0/24".to_string()],
        notes: String::new(),
    }];
    let man_nets = manual_domain_networks(&game_svc).unwrap();
    let g_doms: Vec<String> = [
        "s1.game.ru",
        "s2.game.ru",
        "s3.game.ru",
        "api.game.ru",
        "other.ru",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let g_ans = BTreeMap::from([
        (
            "s1.game.ru".to_string(),
            DnsAnswer::ok(vec!["8.8.8.8".to_string()]),
        ),
        ("s2.game.ru".to_string(), DnsAnswer::fail()),
        (
            "s3.game.ru".to_string(),
            DnsAnswer::ok(vec!["1.1.1.1".to_string()]),
        ),
        (
            "api.game.ru".to_string(),
            DnsAnswer::ok(vec!["104.16.0.1".to_string()]),
        ),
        (
            "other.ru".to_string(),
            DnsAnswer::ok(vec!["8.8.8.8".to_string()]),
        ),
    ]);
    let g_prev = BTreeMap::from([(
        "s2.game.ru".to_string(),
        vec!["8.8.8.9".to_string(), "1.1.1.1".to_string()],
    )]);
    let (g_res, _, _) =
        apply_resolved_snapshot(&g_doms, &g_ans, &HashMap::new(), &g_prev, &man_nets, &tbl)
            .unwrap();
    assert_eq!(
        g_res,
        BTreeMap::from([
            ("s1.game.ru".to_string(), vec!["8.8.8.8".to_string()]),
            ("s2.game.ru".to_string(), vec!["8.8.8.9".to_string()]),
        ])
    );

    // Default full_list_domains does not read external.json
    let services = catalog::load_catalog(&RepoPaths::from_root(repo_root()).services_dir).unwrap();
    assert_eq!(
        full_list_domains(&services, Path::new("non-existent-external.json"), false).unwrap(),
        catalog::catalog_domains(&services, &TIERS)
    );
}

#[test]
fn external_roots_selection_and_tamper_validation() {
    let tbl = ru_table();
    let candidates = BTreeMap::from([
        (
            "goodroot-test.ru".to_string(),
            BTreeSet::from(["roots-src".to_string()]),
        ),
        (
            "mixedroot-test.ru".to_string(),
            BTreeSet::from(["roots-src".to_string()]),
        ),
        (
            "deadroot-test.ru".to_string(),
            BTreeSet::from(["roots-src".to_string()]),
        ),
        (
            "cdnroot-test.ru".to_string(),
            BTreeSet::from(["roots-src".to_string()]),
        ),
    ]);
    let mut answers = BTreeMap::from([
        (
            "goodroot-test.ru".to_string(),
            DnsAnswer::ok(vec!["95.213.0.1".to_string()]),
        ),
        (
            "mixedroot-test.ru".to_string(),
            DnsAnswer::ok(vec!["95.213.0.1".to_string(), "8.8.8.8".to_string()]),
        ),
        ("deadroot-test.ru".to_string(), DnsAnswer::empty()),
        (
            "cdnroot-test.ru".to_string(),
            DnsAnswer::ok(vec!["104.16.0.1".to_string()]),
        ),
    ]);

    let (kept, rejected, dropped) =
        select_roots_with_answers(&candidates, &answers, &tbl, &BTreeMap::new()).unwrap();
    assert_eq!(dropped, 0);
    assert_eq!(
        kept,
        BTreeMap::from([(
            "goodroot-test.ru".to_string(),
            ExternalRootMeta {
                sources: vec!["roots-src".to_string()],
                asn: vec![64501],
            }
        )])
    );
    assert_eq!(
        rejected["mixedroot-test.ru"],
        (FOREIGN.to_string(), vec![64502])
    );
    assert_eq!(rejected["cdnroot-test.ru"].0, GLOBAL_CDN);
    assert_eq!(rejected["deadroot-test.ru"].0, ROOT_UNRESOLVED);

    // DNS silence on next run preserves yesterday's root
    answers.insert("goodroot-test.ru".to_string(), DnsAnswer::fail());
    let (kept_after_fail, _, _) =
        select_roots_with_answers(&candidates, &answers, &tbl, &kept).unwrap();
    assert!(kept_after_fail.contains_key("goodroot-test.ru"));

    // Throttled DNS (< 60% answered) refuses to rewrite roots
    let all_fail: BTreeMap<String, DnsAnswer> = candidates
        .keys()
        .map(|k| (k.clone(), DnsAnswer::fail()))
        .collect();
    assert!(select_roots_with_answers(&candidates, &all_fail, &tbl, &kept).is_err());

    // Tampered external.json roots (covering catalog subdomain or denied CDN ASN) rejected
    let services = catalog::load_catalog(&RepoPaths::from_root(repo_root()).services_dir).unwrap();
    let parent = &catalog::catalog_domains(&services, &TIERS)[0];
    let tmp = tempfile::tempdir().unwrap();
    let ext_file = tmp.path().join("external.json");

    let doc_sub = serde_json::json!({
        "version": 1,
        "roots": {
            format!("sub2.{parent}"): { "sources": ["x"], "asn": [64501] }
        }
    });
    fs::write(&ext_file, json_bytes(&doc_sub).unwrap()).unwrap();
    assert!(catalog::load_external_roots(&services, &ext_file).is_err());

    let doc_cdn = serde_json::json!({
        "version": 1,
        "roots": {
            "cf-test.ru": { "sources": ["x"], "asn": [13335] }
        }
    });
    fs::write(&ext_file, json_bytes(&doc_cdn).unwrap()).unwrap();
    assert!(catalog::load_external_roots(&services, &ext_file).is_err());
}

#[test]
fn log_analyzer_timings_attempts_and_plan_comparison() {
    let lines = [
        "[2026-01-01 00:00:00.000Z] Trying to connect to VPN, server id is hidden",
        "[2026-01-01 00:00:01.000Z] Startup complete",
        "[2026-01-01 00:00:02.000Z] Received handshake response",
        "[2026-01-01 00:00:03.000Z] WindowsRouteMonitor : Adding exclusion route for 5.255.0.0/16",
        "[2026-01-01 00:00:03.001Z] WindowsRouteMonitor : Adding exclusion route for 5.255.1.1/32",
        "[2026-01-01 00:00:03.002Z] WindowsRouteMonitor : Adding exclusion route for /999999",
        "[2026-01-01 00:00:04.000Z] WindowsRouteMonitor : Capturing route to 172.20.15.255/32",
        "[2026-01-01 00:00:04.001Z] WindowsRouteMonitor : Failed to update route: 5010",
        "[2026-01-01 00:00:04.002Z] WindowsRouteMonitor : Routes changed",
        "[2026-01-01 00:00:20.000Z] Parse command: connected",
    ];
    let report = analyze_lines(lines.iter().rev().copied(), None);
    assert_eq!(report.first_connection_seconds, Some(20.0));
    assert_eq!(report.first_handshake_to_connected_seconds, Some(18.0));
    assert_eq!(report.route_update_errors.get("5010"), Some(&1));
    assert_eq!(report.route_change_notifications, 1);
    assert_eq!(report.compacted_routes, 1);
    assert_eq!(report.invalid_route_additions, 1);
    assert!(!serde_json::to_string(&report).unwrap().contains("hidden"));
    assert_eq!(
        analyze_lines(std::iter::empty(), None).first_connection_seconds,
        None
    );

    // State comparison
    let lines2 = [
        "[2026-01-01 00:00:00.000Z] Trying to connect to VPN",
        "[2026-01-01 00:00:01.000Z] Adding exclusion route for 8.8.8.0/24",
        "[2026-01-01 01:00:00.000Z] Trying to connect to VPN",
        "[2026-01-01 01:00:01.000Z] Adding exclusion route for 5.255.0.0/16",
        "[2026-01-01 01:00:02.000Z] Adding exclusion route for /999999",
    ];
    let since = DateTime::parse_from_rfc3339("2026-01-01T01:00:00+00:00").unwrap();
    let rep2 = analyze_lines(lines2.iter().copied(), Some(since));
    assert_eq!(rep2.route_candidates, 1);
    assert_eq!(
        compare_state(
            &rep2,
            &serde_json::json!({"entry_count": 1, "updated_at": "2026-01-01T00:30:00Z", "manual_entries_preserved": 0})
        )
        .status,
        "excess_routes"
    );
    let cmp_with_invalid = compare_state(
        &rep2,
        &serde_json::json!({"entry_count": 2, "updated_at": "2026-01-01T00:30:00Z", "manual_entries_preserved": 0}),
    );
    assert_eq!(cmp_with_invalid.status, "incomplete_or_different_routes");

    let clean_lines = [
        "[2026-01-01 01:00:00.000Z] Trying to connect to VPN",
        "[2026-01-01 01:00:01.000Z] Adding exclusion route for 5.255.0.0/16",
        "[2026-01-01 01:00:02.000Z] Adding exclusion route for 77.88.0.0/18",
    ];
    let rep_clean = analyze_lines(clean_lines.iter().copied(), None);
    let cmp_match = compare_state(
        &rep_clean,
        &serde_json::json!({"entry_count": 2, "updated_at": "2026-01-01T00:30:00Z", "manual_entries_preserved": 0}),
    );
    assert_eq!(cmp_match.status, "counts_match");
    assert_eq!(cmp_match.active_routes_verified, Some(false));
    assert_eq!(
        compare_state(
            &rep2,
            &serde_json::json!({"entry_count": 2, "updated_at": "2026-01-01T02:00:00Z", "manual_entries_preserved": 0})
        )
        .status,
        "unavailable"
    );

    // Separate attempts
    let att_lines = [
        "[2026-01-01 00:00:00.000Z] Trying to connect to VPN",
        "[2026-01-01 00:00:01.000Z] WindowsSplitTunnel : Pushing new Ruleset for Split-Tunnel 3",
        "[2026-01-01 00:00:02.000Z] Received handshake response",
        "[2026-01-01 00:05:00.000Z] Trying to connect to VPN",
        "[2026-01-01 00:05:01.000Z] WindowsSplitTunnel : Pushing new Ruleset for Split-Tunnel 3",
        "[2026-01-01 00:05:02.000Z] WindowsSplitTunnel : New Configuration applied: STATE_RUNNING",
        "[2026-01-01 00:05:03.000Z] Parse command: connected",
    ];
    let attempts = analyze_attempts(att_lines.iter().rev().copied(), None);
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].first_connection_seconds, None);
    assert_eq!(attempts[0].events["app_rules_started"].count, 1);
    assert!(!attempts[0].events.contains_key("app_rules_applied"));
    assert_eq!(attempts[1].first_connection_seconds, Some(3.0));
    assert_eq!(attempts[1].events["app_rules_applied"].count, 1);
}

#[test]
fn fit_full_list_build_options_and_byte_for_byte_dist_parity() {
    let base: Vec<String> = ["a.ru", "b.ru", "c.ru", "d.ru", "e.ru"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let cidrs: Vec<String> = ["95.213.0.0/24", "95.213.1.0/24"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let subs = BTreeMap::from([
        (
            "s1.a.ru".to_string(),
            ExternalDomainMeta {
                parent: "a.ru".to_string(),
                sources: vec!["x".to_string()],
            },
        ),
        (
            "s2.a.ru".to_string(),
            ExternalDomainMeta {
                parent: "a.ru".to_string(),
                sources: vec!["x".to_string(), "y".to_string()],
            },
        ),
    ]);
    let roots = BTreeMap::from([
        (
            "r1.ru".to_string(),
            ExternalRootMeta {
                sources: vec!["x".to_string()],
                asn: vec![64501],
            },
        ),
        (
            "r2.ru".to_string(),
            ExternalRootMeta {
                sources: vec!["x".to_string(), "y".to_string()],
                asn: vec![64501],
            },
        ),
        (
            "r3.ru".to_string(),
            ExternalRootMeta {
                sources: vec!["x".to_string(), "y".to_string()],
                asn: vec![64501],
            },
        ),
    ]);

    let (doms, kept_subs, kept_roots, drop_subs, drop_roots) =
        fit_full_list(&base, &cidrs, &subs, &roots, 10).unwrap();
    assert_eq!(kept_subs, vec!["s2.a.ru", "s1.a.ru"]);
    assert_eq!(kept_roots, vec!["r2.ru"]);
    assert_eq!((drop_subs, drop_roots), (0, 2));
    assert_eq!(doms.len() + cidrs.len(), 10);

    let (_, kept_subs2, kept_roots2, drop_subs2, _) =
        fit_full_list(&base, &cidrs, &subs, &roots, 8).unwrap();
    assert_eq!(kept_subs2, vec!["s2.a.ru"]);
    assert!(kept_roots2.is_empty());
    assert_eq!(drop_subs2, 1);

    assert!(fit_full_list(&base, &cidrs, &subs, &roots, 6).is_err());
    let too_many: Vec<String> = (0..=MAX_FULL_ENTRIES).map(|i| format!("d{i}.ru")).collect();
    assert!(guard_list(&too_many, &[], &[], "test", MAX_FULL_ENTRIES).is_err());

    // Build with --no-ips into temp dir
    let tmp = tempfile::tempdir().unwrap();
    run_build(&BuildOptions {
        root: repo_root().to_path_buf(),
        output_dir: Some(tmp.path().to_path_buf()),
        personal: None,
        with_external: false,
        no_ips: true,
        domain_ips: None,
        built_date: Some("2026-12-29".to_string()),
        dry_run: false,
    })
    .unwrap();
    let no_ip_entries: Vec<serde_json::Value> = serde_json::from_str(
        &fs::read_to_string(tmp.path().join("amnezia-ru-direct.json")).unwrap(),
    )
    .unwrap();
    assert!(no_ip_entries.iter().all(|e| {
        let obj = e.as_object().unwrap();
        obj.len() == 2 && obj.get("ip").and_then(|v| v.as_str()) == Some("")
    }));

    // Verify 100% byte-for-byte parity with committed dist/*
    verify_dist(repo_root()).unwrap();

    // Verify verify_dist rejects CRLF mutation (#23)
    let crlf_root = tempfile::tempdir().unwrap();
    for sub in ["data/services", "config", "dist"] {
        fs::create_dir_all(crlf_root.path().join(sub)).unwrap();
    }
    for dir_rel in ["config", "data", "data/services", "dist"] {
        for entry in fs::read_dir(repo_root().join(dir_rel)).unwrap() {
            let entry = entry.unwrap();
            if entry.path().is_file() {
                fs::copy(
                    entry.path(),
                    crlf_root.path().join(dir_rel).join(entry.file_name()),
                )
                .unwrap();
            }
        }
    }
    verify_dist(crlf_root.path()).unwrap();
    let lf_domains =
        fs::read_to_string(crlf_root.path().join("dist/ru-direct-domains.txt")).unwrap();
    fs::write(
        crlf_root.path().join("dist/ru-direct-domains.txt"),
        lf_domains.replace('\n', "\r\n"),
    )
    .unwrap();
    assert!(
        verify_dist(crlf_root.path()).is_err(),
        "verify_dist must reject CRLF line endings in dist/*"
    );
}

#[test]
fn wg_allowed_ips_forms_exact_disjoint_2_pow_32_partition_and_dns_checks_qtype() {
    use amnezia_route_sync::ipv4::{NON_ROUTABLE, collapse_cidrs};

    // 1. Mathematical proof on committed dist:
    // wg-allowed-ips.txt AND (ru-direct-ipv4.txt UNION NON_ROUTABLE) must be 100% disjoint
    // and their union must equal the entire IPv4 space 0.0.0.0/0 (2^32 = 4,294,967,296 addresses)!
    let wg_raw = fs::read_to_string(repo_root().join("dist/wg-allowed-ips.txt")).unwrap();
    let wg_body = wg_raw
        .trim()
        .strip_prefix("AllowedIPs =")
        .unwrap_or(&wg_raw);
    let wg_nets: Vec<Ipv4Cidr> = wg_body
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Ipv4Cidr::parse_strict(s).unwrap())
        .collect();
    for pair in wg_nets.windows(2) {
        assert!(
            pair[0].end() < pair[1].start(),
            "wg-allowed-ips networks must be strictly sorted and non-overlapping: {} vs {}",
            pair[0],
            pair[1]
        );
    }

    let ru_raw = fs::read_to_string(repo_root().join("dist/ru-direct-ipv4.txt")).unwrap();
    let mut excluded_raw: Vec<Ipv4Cidr> = ru_raw
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Ipv4Cidr::parse_strict(s).unwrap())
        .collect();
    for nr in NON_ROUTABLE {
        excluded_raw.push(Ipv4Cidr::parse_strict(nr).unwrap());
    }
    let excluded = collapse_cidrs(excluded_raw);

    let wg_sum: u64 = wg_nets.iter().map(|c| c.num_addresses()).sum();
    let ex_sum: u64 = excluded.iter().map(|c| c.num_addresses()).sum();
    assert_eq!(
        wg_sum + ex_sum,
        1u64 << 32,
        "wg-allowed-ips ({wg_sum}) + excluded ({ex_sum}) must sum to 2^32"
    );

    let mut all = Vec::with_capacity(wg_nets.len() + excluded.len());
    all.extend_from_slice(&wg_nets);
    all.extend_from_slice(&excluded);
    let universe = collapse_cidrs(all);
    assert_eq!(universe.len(), 1);
    assert_eq!(universe[0].to_string(), "0.0.0.0/0");

    // 2. DNS parser must verify QCOUNT > 0 and QTYPE == A (1) / QCLASS == IN (1) (#17)
    let mut pkt = build_query("gosuslugi.ru", 0x4242).unwrap();
    pkt[2] = 0x81; // QR=1, RD=1
    pkt[3] = 0x80; // RA=1, RCODE=0
    // Mutate QTYPE from A (1) to AAAA (28)
    let qlen = pkt.len();
    pkt[qlen - 4] = 0;
    pkt[qlen - 3] = 28;
    assert!(matches!(
        parse_dns_response(&pkt, 0x4242, "gosuslugi.ru"),
        Err(DnsPacketError::Mismatch(_))
    ));
}

#[test]
fn privacy_scanner_catches_synthetic_leaks() {
    // Dynamically build synthetic forbidden tokens so this test file itself stays 100% clean
    let tmp = tempfile::tempdir().unwrap();
    let fake_uuid = ["12345678", "1234", "1234", "1234", "123456789abc"].join("-");
    fs::write(
        tmp.path().join("leak_uuid.txt"),
        format!("id={fake_uuid}\n"),
    )
    .unwrap();
    assert!(run_privacy_scan(tmp.path()).is_err());
    fs::remove_file(tmp.path().join("leak_uuid.txt")).unwrap();

    let fake_home = format!("/{}/{}/secret.txt", "Users", "alice");
    fs::write(
        tmp.path().join("leak_path.md"),
        format!("path: {fake_home}\n"),
    )
    .unwrap();
    assert!(run_privacy_scan(tmp.path()).is_err());
    fs::remove_file(tmp.path().join("leak_path.md")).unwrap();

    let fake_uri = format!("{}://server.example:443", "vless");
    fs::write(tmp.path().join("leak_uri.txt"), fake_uri).unwrap();
    assert!(run_privacy_scan(tmp.path()).is_err());
    fs::remove_file(tmp.path().join("leak_uri.txt")).unwrap();

    // Clean directory passes
    fs::write(tmp.path().join("clean.md"), "# Public documentation\n").unwrap();
    run_privacy_scan(tmp.path()).unwrap();

    // Shared-hosting ASNs (e.g. REG.RU 197695, Selectel 49505) must be rejected by load_asn_expand
    let bad_expand = tmp.path().join("bad-asn-expand.json");
    fs::write(
        &bad_expand,
        r#"{"version": 1, "asn": {"197695": "REG.RU shared hosting"}}"#,
    )
    .unwrap();
    assert!(catalog::load_asn_expand(&bad_expand).is_err());
}

#[test]
fn round6_external_build_budget_svoygame_core_dns_wire_and_log_audit() {
    use amnezia_route_sync::audit::{analyze_lines, compare_state};
    use amnezia_route_sync::build::BuildOptions;

    // 1. Committed external-mode dry-run build succeeds and respects MAX_FULL_ENTRIES <= 3900 after DNS expansion (B1, B2)
    let ext_manifest = run_build(&BuildOptions {
        root: repo_root().to_path_buf(),
        output_dir: None,
        personal: None,
        with_external: true,
        no_ips: false,
        domain_ips: None,
        built_date: Some("2026-12-30".to_string()),
        dry_run: true,
    })
    .unwrap();
    assert!(
        ext_manifest.entries <= 3_900,
        "external build entries {} exceeded 3900",
        ext_manifest.entries
    );
    assert!(ext_manifest.external_domains > 0 || ext_manifest.external_roots > 0);

    // 2. Explicit missing --domain-ips path must error instead of silently downgrading (B3)
    let missing_ips = repo_root().join("data").join("nonexistent-domain-ips.json");
    assert!(
        run_build(&BuildOptions {
            root: repo_root().to_path_buf(),
            output_dir: None,
            personal: None,
            with_external: false,
            no_ips: false,
            domain_ips: Some(missing_ips),
            built_date: Some("2026-12-30".to_string()),
            dry_run: true,
        })
        .is_err()
    );

    // 3. Public «Своя жизнь» CDN & Launcher hosts are in core gaming catalog (covered in both Full and --lite)
    let services = catalog::load_catalog(&RepoPaths::from_root(repo_root()).services_dir).unwrap();
    let core_domains = catalog::catalog_domains(&services, &["core"]);
    assert!(core_domains.contains(&"cdn-vk.svoygame.com".to_string()));
    assert!(core_domains.contains(&"pc.svoygame.com".to_string()));
    assert!(core_domains.contains(&"cdn.svoygame.com".to_string()));
    assert!(core_domains.contains(&"svoygame.com".to_string()));

    // 4. Numeric-TLD invalid hostnames rejected consistently (D10)
    assert!(!catalog::is_strict_ascii_hostname("999.999.999.999"));
    assert!(!catalog::is_strict_ascii_hostname("1.2.3.999"));
    assert!(catalog::normalize_hostname("999.999.999.999", "test").is_err());

    // 5. DNS wire parser rejects trailing garbage in CNAME RDATA (D1), embedded-dot spoofing (D2), and QDCOUNT != 1 (D3)
    let q = &build_query("www.example.ru", 0x5555).unwrap()[12..];
    let mut bad_cname = Vec::new();
    for h in [0x5555u16, 0x8180, 1, 1, 0, 0] {
        bad_cname.extend_from_slice(&h.to_be_bytes());
    }
    bad_cname.extend_from_slice(q);
    bad_cname.extend_from_slice(b"\xc0\x0c");
    bad_cname.extend_from_slice(&5u16.to_be_bytes());
    bad_cname.extend_from_slice(&1u16.to_be_bytes());
    bad_cname.extend_from_slice(&60u32.to_be_bytes());
    let cname_target = b"\x03cdn\x07example\x02ru\x00EXTRA";
    bad_cname.extend_from_slice(&(cname_target.len() as u16).to_be_bytes());
    bad_cname.extend_from_slice(cname_target);
    assert!(matches!(
        parse_dns_response(&bad_cname, 0x5555, "www.example.ru"),
        Err(DnsPacketError::Malformed(_))
    ));

    // Embedded dot inside a single label ("\x0bexample.com\x00") must NOT match two-label "example.com"
    let q_dot = &build_query("example.com", 0x5556).unwrap()[12..];
    let mut spoof_pkt = Vec::new();
    for h in [0x5556u16, 0x8180, 1, 1, 0, 0] {
        spoof_pkt.extend_from_slice(&h.to_be_bytes());
    }
    spoof_pkt.extend_from_slice(q_dot);
    spoof_pkt.extend_from_slice(b"\x0bexample.com\x00");
    spoof_pkt.extend_from_slice(&1u16.to_be_bytes());
    spoof_pkt.extend_from_slice(&1u16.to_be_bytes());
    spoof_pkt.extend_from_slice(&60u32.to_be_bytes());
    spoof_pkt.extend_from_slice(&4u16.to_be_bytes());
    spoof_pkt.extend_from_slice(&[95, 213, 1, 9]);
    let (_, spoof_addrs) = parse_dns_response(&spoof_pkt, 0x5556, "example.com").unwrap();
    assert!(spoof_addrs.is_empty());

    // 6. Log analyzer catches malformed IPv6 CIDRs (A2) and does NOT count invalid routes toward counts_match (A3)
    let log_lines = [
        "[2026-12-30 10:00:00.000Z] Trying to connect to VPN",
        "[2026-12-30 10:00:01.000Z] Adding exclusion route for 77.88.0.0/18",
        "[2026-12-30 10:00:01.100Z] Adding exclusion route for 2001:db8::/999",
        "[2026-12-30 10:00:02.000Z] Parse command: connected",
    ];
    let rep = analyze_lines(log_lines, None);
    assert_eq!(rep.unique_routes, 1);
    assert_eq!(rep.invalid_route_additions, 1);
    let st = serde_json::json!({
        "entry_count": 2,
        "manual_entries_preserved": 0,
        "updated_at": "2026-12-30T09:00:00Z"
    });
    let cmp = compare_state(&rep, &st);
    assert_ne!(cmp.status, "counts_match");
}
