use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use chrono::{Duration as ChronoDuration, Utc};

use amnezia_route_sync::bootstrap::{
    BIN_LINUX_ARM64, BIN_LINUX_X64, BIN_MACOS_UNIVERSAL, BIN_WINDOWS_X64, DEFAULT_REPO,
    run_render_bootstrap,
};
use amnezia_route_sync::error::{AppError, Result};
use amnezia_route_sync::ipv4::Ipv4Cidr;
use amnezia_route_sync::platform::common::{
    SMB_MARK, SmbPatchOutcome, WatchWake, apply_linux_conf_routing_state,
    build_macos_launch_agent_plist, hash_linux_conf_servers_section, is_claude_cli_entrypoint,
    parse_linux_conf_routing_state, patch_nsmb_conf, perform_rtmp_handshake,
    render_linux_systemd_service, render_linux_systemd_timer, run_interface_watch,
    unpatch_nsmb_conf, wait_for_interface_changes, wired_beats_competitors,
};
use amnezia_route_sync::qt::{
    assert_qt_codec, decode_linux_ini_variant, decode_windows_registry_variant,
    encode_linux_ini_variant, encode_windows_registry_variant,
};
use amnezia_route_sync::sync::{
    DnsCacheDoc, LIST_FULL_IP, LIST_LITE, PlatformBackend, ROUTE_MODE_VPN_ALL_EXCEPT_SITES,
    RoutingState, SessionState, SyncOptions, compute_compacted_route_plan, load_prepared_plan,
    load_protected_ips, parse_import_list, resolve_client_domains, run_self_test, run_sync,
    save_prepared_plan,
};
use amnezia_route_sync::util::json_bytes;

#[test]
fn qt_codec_windows_registry_and_linux_ini_roundtrips() {
    assert_qt_codec().unwrap();

    // Empty map
    let empty: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let win_empty = encode_windows_registry_variant(&empty).unwrap();
    assert_eq!(decode_windows_registry_variant(&win_empty).unwrap(), empty);
    assert_eq!(decode_windows_registry_variant(&[]).unwrap(), empty);

    let lin_empty = encode_linux_ini_variant(&empty).unwrap();
    assert_eq!(decode_linux_ini_variant(&lin_empty).unwrap(), empty);

    // Rich map with CIDRs, domains, multiple IPs, and hex-escape boundary characters
    let mut map = BTreeMap::new();
    map.insert("10.0.0.0/8".to_string(), Vec::new());
    map.insert("192.168.0.0/16".to_string(), Vec::new());
    map.insert(
        "gosuslugi.ru".to_string(),
        vec!["109.207.1.97".to_string(), "109.207.1.118".to_string()],
    );
    // Keys starting with 'a'..'f' / '0'..'9' test Qt INI `\x0` + hex-digit disambiguation!
    map.insert("avito.ru".to_string(), vec!["146.158.48.1".to_string()]);
    map.insert("2gis.ru".to_string(), vec!["91.221.37.1".to_string()]);
    map.insert("xn--80a1acny.xn--p1ai".to_string(), Vec::new());
    // Cyrillic & non-ASCII UTF-16 code units (including low byte >= 0x80 like U+20BD '₽')
    map.insert("госуслуги.рф".to_string(), vec!["109.207.1.97".to_string()]);
    map.insert("тест-₽.рф".to_string(), Vec::new());

    let win_bytes = encode_windows_registry_variant(&map).unwrap();
    assert_eq!(decode_windows_registry_variant(&win_bytes).unwrap(), map);

    let lin_str = encode_linux_ini_variant(&map).unwrap();
    assert_eq!(decode_linux_ini_variant(&lin_str).unwrap(), map);

    // Corrupt / overflowed \x hex escapes, >255 octal escapes, unquoted comma, and unterminated quote must fail closed
    assert!(decode_linux_ini_variant(r#"@Variant(\x1000000000000000000001)"#).is_err());
    assert!(decode_linux_ini_variant(r#"@Variant(\xfff)"#).is_err());
    assert!(decode_linux_ini_variant(r#"@Variant(\x)"#).is_err());
    assert!(decode_linux_ini_variant(r#"@Variant(\400)"#).is_err());
    assert!(decode_linux_ini_variant(r#"@Variant(abc,def)"#).is_err());
    assert!(decode_linux_ini_variant(r#""@Variant(unterminated)"#).is_err());
    // Multi-byte UTF-8 char immediately after `\` must never panic on char boundary (#8)
    assert!(decode_linux_ini_variant(r"@Variant(\я)").is_err());

    // Exact upstream Qt 6.8 `QSettingsPrivate::iniUnescapedStringList` (StOctEscape + StHexEscape) parity check!
    // Verifies that real Qt 6 on Linux decodes every digit '0'..'7', '8'..'9', 'a'..'f', 'A'..'F' after UTF-16BE NUL
    // and special count/length bytes (',' = 44, ';' = 59, '=' = 61, '"' = 34, 200 = 0xC8) byte-for-byte identically.
    fn qt6_reference_unescape_to_latin1(ini_val: &str) -> Vec<u8> {
        let b = ini_val.as_bytes();
        let mut i = 0usize;
        let mut out: Vec<u16> = Vec::new();
        let mut in_quotes = false;
        let mut quoted = false;
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        let mut chop_limit = 0usize;
        while i < b.len() {
            match b[i] {
                b'\\' => {
                    i += 1;
                    if i >= b.len() {
                        break;
                    }
                    let c = b[i];
                    i += 1;
                    let esc = match c {
                        b'a' => Some(0x07u16),
                        b'b' => Some(0x08),
                        b'f' => Some(0x0C),
                        b'n' => Some(0x0A),
                        b'r' => Some(0x0D),
                        b't' => Some(0x09),
                        b'v' => Some(0x0B),
                        b'"' => Some(b'"' as u16),
                        b'?' => Some(b'?' as u16),
                        b'\'' => Some(b'\'' as u16),
                        b'\\' => Some(b'\\' as u16),
                        _ => None,
                    };
                    if let Some(v) = esc {
                        out.push(v);
                        chop_limit = out.len();
                        continue;
                    }
                    if c == b'x' && i < b.len() && b[i].is_ascii_hexdigit() {
                        let mut v: u16 = 0;
                        while i < b.len() && b[i].is_ascii_hexdigit() {
                            let h = match b[i] {
                                b'0'..=b'9' => (b[i] - b'0') as u16,
                                b'a'..=b'f' => (b[i] - b'a' + 10) as u16,
                                b'A'..=b'F' => (b[i] - b'A' + 10) as u16,
                                _ => unreachable!(),
                            };
                            v = v.wrapping_shl(4).wrapping_add(h);
                            i += 1;
                        }
                        out.push(v);
                        chop_limit = out.len();
                    } else if matches!(c, b'0'..=b'7') {
                        // Upstream Qt 6 StOctEscape!
                        let mut v: u16 = (c - b'0') as u16;
                        while i < b.len() && matches!(b[i], b'0'..=b'7') {
                            v = v.wrapping_shl(3).wrapping_add((b[i] - b'0') as u16);
                            i += 1;
                        }
                        out.push(v);
                        chop_limit = out.len();
                    } else {
                        chop_limit = out.len();
                    }
                }
                b'"' => {
                    i += 1;
                    quoted = true;
                    in_quotes = !in_quotes;
                    if !in_quotes {
                        while i < b.len() && matches!(b[i], b' ' | b'\t') {
                            i += 1;
                        }
                        chop_limit = out.len();
                    }
                }
                b',' if !in_quotes => panic!("unexpected unquoted comma in Qt 6 single QVariant"),
                _ => {
                    let s = &ini_val[i..];
                    let ch = s.chars().next().unwrap();
                    for u in ch.encode_utf16(&mut [0u16; 2]) {
                        out.push(*u);
                    }
                    i += ch.len_utf8();
                }
            }
        }
        if !quoted {
            while out.len() > chop_limit && matches!(out.last().copied(), Some(0x20 | 0x09)) {
                out.pop();
            }
        }
        out.into_iter()
            .map(|u| u8::try_from(u).expect("valid Latin-1 QChar"))
            .collect()
    }

    let mut stress_map = map.clone();
    // 22-char domain -> UTF-16 byte length 44 == b','; 17-char domain -> byte length 34 == b'"'
    stress_map.insert(
        "twenty-two-chars-a.com".to_string(),
        vec!["7.7.7.7".to_string()],
    );
    stress_map.insert("seventeen-chr.com".to_string(), vec!["0.1.2.3".to_string()]);
    stress_map.insert(
        "FABERLIC.EXAMPLE".to_string(),
        vec!["8.9.10.11".to_string()],
    );
    for idx in 0..200u32 {
        stress_map.insert(format!("host-{idx:03}.example.ru"), Vec::new());
    }
    let stress_ini = encode_linux_ini_variant(&stress_map).unwrap();
    let qt6_latin1 = qt6_reference_unescape_to_latin1(&stress_ini);
    assert!(qt6_latin1.starts_with(b"@Variant(") && qt6_latin1.ends_with(b")"));
    let expected_qstream = amnezia_route_sync::qt::encode_qvariant_map_stream(&stress_map).unwrap();
    assert_eq!(
        &qt6_latin1[9..qt6_latin1.len() - 1],
        expected_qstream.as_slice(),
        "Qt 6.8 iniUnescapedStringList decoded stream must match QDataStream byte-for-byte!"
    );
    assert_eq!(decode_linux_ini_variant(&stress_ini).unwrap(), stress_map);

    // Also verify decoder accepts UTF-8 Latin-1 codepoint U+00C8 ('È') & octal escapes written by hand/Qt
    let utf8_latin1_ini = stress_ini.replace("\\xc8", "\u{00c8}");
    assert_eq!(
        decode_linux_ini_variant(&utf8_latin1_ini).unwrap(),
        stress_map
    );

    // Inline `;` comments and `[general]` fallback in read_qt_ini_value
    let inline_comment_ini = "[general]\nConf/routeMode=2 ; inline comment\nConf\\sitesSplitTunnelingEnabled=true ; comment\n";
    let parsed_inline = parse_linux_conf_routing_state(inline_comment_ini).unwrap();
    assert_eq!(parsed_inline.mode, Some(2));
    assert_eq!(parsed_inline.enabled, Some(true));

    // Surgical Linux AmneziaVPN.conf patching preserves [Servers] byte-for-byte
    let original_ini = "\
[General]
locale=ru_RU

[Conf]
autoConnect=true
killSwitchEnabled=true
routeMode=0

[Servers]
defaultServerIndex=1
serversList=\"@ByteArray(SECRET_ENCRYPTED_SERVERS_PAYLOAD)\"
";
    let pre_hash = hash_linux_conf_servers_section(original_ini);
    let desired = RoutingState {
        sites: map.clone(),
        mode: Some(ROUTE_MODE_VPN_ALL_EXCEPT_SITES),
        enabled: Some(true),
    };
    let patched = apply_linux_conf_routing_state(original_ini, &desired).unwrap();
    assert!(patched.contains("autoConnect=true"));
    assert!(patched.contains("killSwitchEnabled=true"));
    assert!(patched.contains("SECRET_ENCRYPTED_SERVERS_PAYLOAD"));
    assert_eq!(hash_linux_conf_servers_section(&patched), pre_hash);
    assert_eq!(parse_linux_conf_routing_state(&patched).unwrap(), desired);

    // UTF-8 BOM before `[Conf]` and `[General]` legacy `Conf\routeMode` upgrade (#9, #10)
    let bom_and_general_ini = "\u{FEFF}[General]\nlocale=ru_RU\nConf\\routeMode=0\nConf/sitesSplitTunnelingEnabled=false\n\n[Servers]\nserversList=KEEP_ME\n";
    let bom_srv_hash = hash_linux_conf_servers_section(bom_and_general_ini);
    assert_ne!(
        bom_srv_hash,
        hash_linux_conf_servers_section("[General]\nlocale=ru_RU\n")
    );
    let upgraded_ini = apply_linux_conf_routing_state(bom_and_general_ini, &desired).unwrap();
    assert!(!upgraded_ini.contains("Conf\\routeMode"));
    assert!(!upgraded_ini.contains("Conf/sitesSplitTunnelingEnabled"));
    assert_eq!(
        hash_linux_conf_servers_section(&upgraded_ini),
        bom_srv_hash,
        "UTF-8 BOM + [General] upgrade must preserve [Servers] hash"
    );
    assert_eq!(
        parse_linux_conf_routing_state(&upgraded_ini).unwrap(),
        desired
    );
}

// --- Mock PlatformBackend for Mac/Linux/Windows transaction invariants -------

struct MockBackend {
    use_compaction: bool,
    local_subnets: bool,
    state: RefCell<RoutingState>,
    servers_hash: RefCell<String>,
    session: RefCell<SessionState>,
    calls: RefCell<Vec<&'static str>>,
    notifications: Cell<usize>,
    fail_on_write_call: Cell<Option<usize>>,
    write_count: Cell<usize>,
    race_gui_on_write: Cell<bool>,
    client_close_err: RefCell<Option<String>>,
    client_stopped_err: RefCell<Option<String>>,
}

impl MockBackend {
    fn new_ip_only() -> Self {
        let mut initial_sites = BTreeMap::new();
        initial_sites.insert(
            "manual.example".to_string(),
            vec!["203.0.113.20".to_string()],
        );
        Self {
            use_compaction: false,
            local_subnets: false,
            state: RefCell::new(RoutingState {
                sites: initial_sites,
                mode: Some(ROUTE_MODE_VPN_ALL_EXCEPT_SITES),
                enabled: Some(true),
            }),
            servers_hash: RefCell::new("servers-sha256-fixed".to_string()),
            session: RefCell::new(SessionState {
                gui_running: true,
                connected: true,
                auto_connect: true,
                server_index: 2,
            }),
            calls: RefCell::new(Vec::new()),
            notifications: Cell::new(0),
            fail_on_write_call: Cell::new(None),
            write_count: Cell::new(0),
            race_gui_on_write: Cell::new(false),
            client_close_err: RefCell::new(None),
            client_stopped_err: RefCell::new(None),
        }
    }
}

impl PlatformBackend for MockBackend {
    fn platform_name(&self) -> &'static str {
        "MockOS"
    }
    fn default_list_url(&self, lite: bool) -> &'static str {
        if lite { LIST_LITE } else { LIST_FULL_IP }
    }
    fn uses_domain_compaction(&self) -> bool {
        self.use_compaction
    }
    fn default_local_subnets(&self) -> bool {
        self.local_subnets
    }
    fn default_state_dir(&self) -> PathBuf {
        std::env::temp_dir().join("amnezia-mock-unused")
    }
    fn managed_filename(&self) -> &'static str {
        "managed-cidrs.json"
    }
    fn journal_filename(&self) -> &'static str {
        ".route-transaction.json"
    }
    fn acquire_lock(&self, state_dir: &Path) -> Result<Option<Box<dyn std::any::Any>>> {
        fs::create_dir_all(state_dir)?;
        Ok(Some(Box::new(())))
    }
    fn verify_app_installed(&self) -> Result<String> {
        Ok("5.0.1".to_string())
    }
    fn warn_broken_ipv6(&self) {}

    fn read_routing_state(&self) -> Result<RoutingState> {
        Ok(self.state.borrow().clone())
    }
    fn snapshot_raw_settings(&self) -> Result<serde_json::Value> {
        Ok(serde_json::to_value(self.state.borrow().clone())?)
    }
    fn protected_servers_hash(&self) -> Result<String> {
        Ok(self.servers_hash.borrow().clone())
    }
    fn write_and_verify_routing_state(&self, desired: &RoutingState, pre_hash: &str) -> Result<()> {
        self.calls.borrow_mut().push("write");
        let n = self.write_count.get() + 1;
        self.write_count.set(n);
        if self.race_gui_on_write.get() {
            // Simulate partial/corrupted mid-flight state when GUI races during write
            let mut partial = desired.clone();
            partial.mode = Some(0);
            *self.state.borrow_mut() = partial;
            self.session.borrow_mut().gui_running = true;
            return Ok(());
        }
        *self.state.borrow_mut() = desired.clone();
        if self.fail_on_write_call.get() == Some(n) {
            return Err(AppError::Update(
                "simulated failure after write".to_string(),
            ));
        }
        if self.protected_servers_hash()? != pre_hash {
            return Err(AppError::Update("servers hash changed".to_string()));
        }
        Ok(())
    }
    fn restore_raw_settings(&self, snapshot: &serde_json::Value, _pre_hash: &str) -> Result<()> {
        self.calls.borrow_mut().push("restore_raw");
        let prev: RoutingState = serde_json::from_value(snapshot.clone())?;
        *self.state.borrow_mut() = prev;
        Ok(())
    }
    fn inspect_session(&self, server_index_override: i32) -> Result<SessionState> {
        let mut s = self.session.borrow().clone();
        if server_index_override >= 0 {
            s.server_index = server_index_override;
        }
        Ok(s)
    }
    fn validate_session_for_mutation(
        &self,
        session: &SessionState,
        no_restart: bool,
    ) -> Result<()> {
        if no_restart && (session.gui_running || session.connected) {
            return Err(AppError::Update("--no-restart active".to_string()));
        }
        Ok(())
    }
    fn close_privacy_clients(
        &self,
        _state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()> {
        if keep_clients_open && allow_reconnect {
            return Ok(());
        }
        self.calls.borrow_mut().push("close_clients");
        if let Some(ref msg) = *self.client_close_err.borrow() {
            return Err(AppError::Update(msg.clone()));
        }
        Ok(())
    }
    fn assert_privacy_clients_stopped(
        &self,
        _state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()> {
        if keep_clients_open && allow_reconnect {
            return Ok(());
        }
        if let Some(ref msg) = *self.client_stopped_err.borrow() {
            return Err(AppError::SessionChanged(msg.clone()));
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
        let s = self.session.borrow();
        if s.gui_running || s.connected {
            return Err(AppError::SessionChanged(
                "AmneziaVPN started during write".to_string(),
            ));
        }
        Ok(())
    }
    fn stop_amnezia(
        &self,
        _session: &SessionState,
        state_dir: &Path,
        keep_clients_open: bool,
        allow_reconnect: bool,
    ) -> Result<()> {
        if !allow_reconnect {
            return Err(AppError::UpdateDeferred(
                "Обновление отложено: VPN работает".to_string(),
            ));
        }
        self.assert_privacy_clients_stopped(state_dir, keep_clients_open, allow_reconnect)?;
        self.calls.borrow_mut().push("stop");
        let mut s = self.session.borrow_mut();
        s.gui_running = false;
        s.connected = false;
        Ok(())
    }
    fn restore_amnezia(&self, session: &SessionState) -> Result<()> {
        self.calls.borrow_mut().push("relaunch");
        *self.session.borrow_mut() = session.clone();
        Ok(())
    }
    fn notify_deferred(&self, _import_path: &Path) {
        self.notifications.set(self.notifications.get() + 1);
    }
}

fn write_valid_import_json(path: &Path, domains: &[&str], extra_cidrs: &[&str]) {
    // parse_import_list enforces MIN_ENTRIES=300 and MIN_ROUTES=40
    let mut items = Vec::new();
    for d in domains {
        items.push(serde_json::json!({"hostname": d, "ip": ""}));
    }
    for c in extra_cidrs {
        items.push(serde_json::json!({"hostname": c, "ip": ""}));
    }
    // Pad with 300 distinct public /24s inside 5.136.0.0..5.140.0.0 (avoiding sibling merge by taking odd /24s!)
    for i in 0..320u32 {
        let octet2 = ((i * 2) / 256) as u8 + 136;
        let octet3 = ((i * 2) % 256) as u8;
        items.push(serde_json::json!({
            "hostname": format!("5.{octet2}.{octet3}.0/24"),
            "ip": ""
        }));
    }
    fs::write(path, json_bytes(&items).unwrap()).unwrap();
}

#[test]
fn mock_backend_managed_routes_deferral_rollback_and_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let list_a = tmp.path().join("list_a.json");
    let list_b = tmp.path().join("list_b.json");
    let list_c = tmp.path().join("list_c.json");

    write_valid_import_json(
        &list_a,
        &["old.example.ru", "shared.example.ru"],
        &["8.8.8.0/24"],
    );
    write_valid_import_json(
        &list_b,
        &["shared.example.ru", "new.example.ru"],
        &["9.9.9.0/24"],
    );
    write_valid_import_json(&list_c, &["ignored.example.ru"], &["8.8.4.0/24"]);

    let backend = MockBackend::new_ip_only();

    // 1. Apply list_a with --with-domains and --allow-vpn-reconnect
    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_a.to_string_lossy().into_owned()),
            with_domains: true,
            allow_vpn_reconnect: true,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        *backend.calls.borrow(),
        vec!["close_clients", "stop", "write", "relaunch"]
    );
    assert!(backend.state.borrow().sites.contains_key("manual.example"));
    assert!(backend.state.borrow().sites.contains_key("old.example.ru"));
    assert!(backend.state.borrow().sites.contains_key("8.8.8.0/24"));

    // Simulate Amnezia resolving shared.example.ru IP
    backend.state.borrow_mut().sites.insert(
        "shared.example.ru".to_string(),
        vec!["77.88.55.80".to_string()],
    );

    // 2. Unchanged list_a does NOT stop VPN, write preferences, or close clients
    backend.calls.borrow_mut().clear();
    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_a.to_string_lossy().into_owned()),
            with_domains: true,
            allow_vpn_reconnect: false,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(backend.calls.borrow().is_empty());
    let st_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(state_dir.join("status.json")).unwrap()).unwrap();
    assert_eq!(st_json["changed"], false);

    // 3. Apply list_b -> removes old.example.ru & 8.8.8.0/24, preserves manual.example & resolved IP of shared.example.ru
    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_b.to_string_lossy().into_owned()),
            with_domains: true,
            allow_vpn_reconnect: true,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    {
        let sites = &backend.state.borrow().sites;
        assert!(sites.contains_key("manual.example"));
        assert!(!sites.contains_key("old.example.ru"));
        assert!(!sites.contains_key("8.8.8.0/24"));
        assert_eq!(
            sites.get("shared.example.ru").unwrap(),
            &vec!["77.88.55.80".to_string()]
        );
        assert!(sites.contains_key("new.example.ru"));
        assert!(sites.contains_key("9.9.9.0/24"));
    }

    // 4. Switching to default IP-only removes managed domains while keeping manual.example
    backend.calls.borrow_mut().clear();
    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_c.to_string_lossy().into_owned()),
            with_domains: false,
            allow_vpn_reconnect: true,
            keep_clients_open: true,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    // keep_clients_open + allow_vpn_reconnect skipped close_clients!
    assert_eq!(*backend.calls.borrow(), vec!["stop", "write", "relaunch"]);
    assert!(
        !backend
            .state
            .borrow()
            .sites
            .contains_key("shared.example.ru")
    );
    assert!(
        !backend
            .state
            .borrow()
            .sites
            .contains_key("ignored.example.ru")
    );
    assert!(backend.state.borrow().sites.contains_key("manual.example"));
    assert!(backend.state.borrow().sites.contains_key("8.8.4.0/24"));

    // 5. --keep-clients-open WITHOUT --allow-vpn-reconnect is rejected
    assert!(
        run_sync(
            &backend,
            &SyncOptions {
                source: Some(list_a.to_string_lossy().into_owned()),
                allow_vpn_reconnect: false,
                keep_clients_open: true,
                state_dir: Some(state_dir.clone()),
                ..Default::default()
            },
        )
        .is_err()
    );

    // 6. Active VPN without --allow-vpn-reconnect defers update & notifies only once per list
    backend.calls.borrow_mut().clear();
    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_a.to_string_lossy().into_owned()),
            allow_vpn_reconnect: false,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(backend.calls.borrow().is_empty());
    assert!(state_dir.join("deferred-update.json").is_file());
    assert!(state_dir.join("deferred-import.json").is_file());
    assert_eq!(backend.notifications.get(), 1);

    // Repeat same deferred list -> notification count remains 1
    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_a.to_string_lossy().into_owned()),
            allow_vpn_reconnect: false,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(backend.notifications.get(), 1);

    // 7. --apply-deferred applies deferred update cleanly once VPN is offline
    *backend.session.borrow_mut() = SessionState {
        gui_running: false,
        connected: false,
        auto_connect: true,
        server_index: 2,
    };
    run_sync(
        &backend,
        &SyncOptions {
            apply_deferred: true,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!state_dir.join("deferred-update.json").exists());
    assert!(backend.state.borrow().sites.contains_key("8.8.8.0/24"));

    // 8. Simulated failure after write rolls back state & managed list cleanly
    let snapshot_before_fail = backend.state.borrow().clone();
    let next_write_idx = backend.write_count.get() + 1;
    backend.fail_on_write_call.set(Some(next_write_idx));
    assert!(
        run_sync(
            &backend,
            &SyncOptions {
                source: Some(list_b.to_string_lossy().into_owned()),
                state_dir: Some(state_dir.clone()),
                ..Default::default()
            },
        )
        .is_err()
    );
    backend.fail_on_write_call.set(None);
    assert_eq!(*backend.state.borrow(), snapshot_before_fail);
    assert!(!state_dir.join(backend.journal_filename()).exists());

    // 9. GUI start race during write blocks rollback and preserves recovery journal
    backend.race_gui_on_write.set(true);
    let err_race = run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_b.to_string_lossy().into_owned()),
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err_race.to_string().contains("journal"));
    assert!(state_dir.join(backend.journal_filename()).is_file());
    backend.race_gui_on_write.set(false);

    // Recovery while GUI/VPN is still running without --allow-vpn-reconnect returns UpdateDeferred & keeps journal
    let defer_rec = run_sync(
        &backend,
        &SyncOptions {
            recover_only: true,
            allow_vpn_reconnect: false,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(defer_rec.is_deferred());
    assert!(state_dir.join(backend.journal_filename()).is_file());

    // Once GUI/VPN closes, recover_only rolls back to snapshot_before_fail and clears journal!
    backend.session.borrow_mut().gui_running = false;
    run_sync(
        &backend,
        &SyncOptions {
            recover_only: true,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!state_dir.join(backend.journal_filename()).exists());
    assert_eq!(*backend.state.borrow(), snapshot_before_fail);
}

#[test]
fn windows_dns_compaction_prepared_plan_and_protected_ips() {
    let tmp = tempfile::tempdir().unwrap();
    let list_path = tmp.path().join("win_list.json");
    let mut entries = vec![
        serde_json::json!({"hostname": "gosuslugi.ru", "ips": ["109.207.1.97"], "ip": "109.207.1.97"}),
        serde_json::json!({"hostname": "unresolved.ru", "ips": [], "ip": ""}),
        serde_json::json!({"hostname": "5.255.0.0/16", "ip": ""}),
    ];
    for i in 0..310u32 {
        let o2 = ((i * 2) / 256) as u8 + 136;
        let o3 = ((i * 2) % 256) as u8;
        entries.push(serde_json::json!({"hostname": format!("5.{o2}.{o3}.0/24"), "ip": ""}));
    }
    let raw_text = String::from_utf8(json_bytes(&entries).unwrap()).unwrap();
    fs::write(&list_path, &raw_text).unwrap();

    // Protected IP guard carves out /32 from covering subnets and domain snapshots without failing
    let prot_file = tmp.path().join("protected-ips.json");
    fs::write(
        &prot_file,
        r#"{"protected_ips":["5.255.10.20","109.207.1.97"]}"#,
    )
    .unwrap();
    let prot_set = load_protected_ips(&prot_file).unwrap();
    let carved_parsed = parse_import_list(&raw_text, "win_list", &prot_set).unwrap();
    assert!(!carved_parsed.domain_addresses.contains_key("gosuslugi.ru"));
    let carved_nets: Vec<Ipv4Cidr> = carved_parsed
        .cidrs
        .iter()
        .map(|c| Ipv4Cidr::parse_strict(c).unwrap())
        .collect();
    let protected_host: std::net::Ipv4Addr = "5.255.10.20".parse().unwrap();
    let neighbor_host: std::net::Ipv4Addr = "5.255.10.21".parse().unwrap();
    assert!(!carved_nets.iter().any(|n| n.contains_addr(protected_host)));
    assert!(carved_nets.iter().any(|n| n.contains_addr(neighbor_host)));

    // Clean parse
    let mut parsed = parse_import_list(&raw_text, "win_list", &BTreeSet::new()).unwrap();
    parsed.domains.push("a.rtmps.youtube.com".to_string());
    parsed.domains.push("b.rtmps.youtube.com".to_string());
    parsed.domains.sort();

    // Cache hit within freshness window
    let cache_path = tmp.path().join("dns-cache.json");
    let fresh_cache = DnsCacheDoc {
        version: 1,
        updated_at: (Utc::now() - ChronoDuration::minutes(30)).to_rfc3339(),
        domains: parsed.domains.clone(),
        addresses: BTreeMap::from([
            // GeoDNS returned foreign IP 8.8.8.8 for gosuslugi.ru, but snapshot has 109.207.1.97 -> snapshot must win!
            ("gosuslugi.ru".to_string(), vec!["8.8.8.8".to_string()]),
            // YouTube ingest uses fresh DNS priority -> 142.250.150.12
            (
                "a.rtmps.youtube.com".to_string(),
                vec!["142.250.150.12".to_string()],
            ),
            (
                "b.rtmps.youtube.com".to_string(),
                vec!["142.250.150.13".to_string()],
            ),
        ]),
        last_known_addresses: BTreeMap::new(),
        complete: true,
    };
    fs::write(&cache_path, json_bytes(&fresh_cache).unwrap()).unwrap();

    let dns = resolve_client_domains(&parsed.domains, &cache_path, 6, 5, 4);
    assert!(dns.cached);

    let plan =
        compute_compacted_route_plan(&parsed, &dns, &BTreeMap::new(), &[], true, &BTreeSet::new())
            .unwrap();
    // Snapshot IP 109.207.1.97/32 won over GeoDNS 8.8.8.8/32, and adjacent .12+.13 collapsed to /31!
    assert!(plan.entries.contains(&"109.207.1.97/32".to_string()));
    assert!(!plan.entries.contains(&"8.8.8.8/32".to_string()));
    assert!(plan.entries.contains(&"142.250.150.12/31".to_string()));
    assert_eq!(plan.unresolved_domain_count, 1);

    // Protected IP post-DNS check catches resolved domain IP
    let prot_yt = BTreeSet::from(["142.250.150.12".parse::<Ipv4Addr>().unwrap()]);
    assert!(
        compute_compacted_route_plan(&parsed, &dns, &BTreeMap::new(), &[], true, &prot_yt).is_err()
    );

    // Prepared plan handoff & mismatch rejection
    let prep_file = tmp.path().join("prepared.json");
    let opts = SyncOptions {
        youtube_ingest_direct: true,
        dns_cache_hours: 6,
        ..Default::default()
    };
    save_prepared_plan(&prep_file, "src-a", &opts, &parsed, &dns, &BTreeSet::new()).unwrap();
    let (loaded_list, loaded_dns) =
        load_prepared_plan(&prep_file, "src-a", &opts, &BTreeSet::new(), &cache_path).unwrap();
    assert_eq!(loaded_list.cidrs.len(), parsed.cidrs.len());
    assert_eq!(loaded_dns.addresses, dns.addresses);

    // Parameter mismatch must fail
    let mut wrong_opts = opts.clone();
    wrong_opts.lite = !opts.lite;
    assert!(
        load_prepared_plan(
            &prep_file,
            "src-a",
            &wrong_opts,
            &BTreeSet::new(),
            &cache_path
        )
        .is_err()
    );
}

#[test]
fn cross_platform_nsmb_launchd_systemd_rtmp_watch_and_bootstrap() {
    // 1. macOS nsmb.conf patch & unpatch
    let first = match patch_nsmb_conf(None) {
        SmbPatchOutcome::Patched(s) => s,
        _ => panic!("expected Patched"),
    };
    assert!(first.contains(SMB_MARK) && first.contains("mc_on=no"));
    assert!(matches!(
        patch_nsmb_conf(Some(&first)),
        SmbPatchOutcome::AlreadyPatchedByUs
    ));
    assert_eq!(unpatch_nsmb_conf(&first), None);

    let user_conf = "[default]\nsigning_required=no\n";
    let patched_user = match patch_nsmb_conf(Some(user_conf)) {
        SmbPatchOutcome::Patched(s) => s,
        _ => panic!("expected Patched"),
    };
    assert_eq!(unpatch_nsmb_conf(&patched_user).as_deref(), Some(user_conf));

    let explicit_user = "[default]\nmc_on=yes\n";
    assert!(matches!(
        patch_nsmb_conf(Some(explicit_user)),
        SmbPatchOutcome::AlreadyConfiguredByUser
    ));
    assert_eq!(
        unpatch_nsmb_conf(explicit_user).as_deref(),
        Some(explicit_user)
    );

    // 2. macOS LaunchAgent plist invariants
    let plist_bytes = build_macos_launch_agent_plist(
        "/opt/amnezia-route-sync",
        &["--lite".to_string()],
        "/var/db/pending.json",
        "/var/log/out.log",
        "/var/log/err.log",
    )
    .unwrap();
    let pval: plist::Value = plist::from_bytes(&plist_bytes).unwrap();
    let pdict = pval.as_dictionary().unwrap();
    assert_eq!(
        pdict.get("RunAtLoad").and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert!(!pdict.contains_key("StartInterval"));
    let args: Vec<&str> = pdict
        .get("ProgramArguments")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|v| v.as_string())
        .collect();
    assert_eq!(args, vec!["/opt/amnezia-route-sync", "sync", "--lite"]);
    assert!(!args.contains(&"--allow-vpn-reconnect"));

    // 3. Linux systemd service & timer
    let svc =
        render_linux_systemd_service("/usr/local/bin/amnezia-route-sync", &["--lite".to_string()]);
    assert!(svc.contains("ExecStart=\"/usr/local/bin/amnezia-route-sync\" sync --lite"));
    assert!(svc.contains("UMask=0077"));
    let tmr = render_linux_systemd_timer();
    assert!(tmr.contains("OnCalendar=Sun *-*-* 12:00:00"));

    // 4. RTMP C0+C1 / S0+S1 / C2 / S2 full-duplex handshake
    struct DuplexPipe {
        rx: Arc<Mutex<(Vec<u8>, usize)>>,
        tx: Arc<Mutex<Vec<u8>>>,
    }
    impl Read for DuplexPipe {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            loop {
                {
                    let mut guard = self.rx.lock().unwrap();
                    let avail = guard.0.len() - guard.1;
                    if avail > 0 {
                        let n = avail.min(buf.len());
                        buf[..n].copy_from_slice(&guard.0[guard.1..guard.1 + n]);
                        guard.1 += n;
                        return Ok(n);
                    }
                }
                thread::yield_now();
            }
        }
    }
    impl Write for DuplexPipe {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.tx.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let c2s = Arc::new(Mutex::new((Vec::new(), 0usize)));
    let s2c = Arc::new(Mutex::new((Vec::new(), 0usize)));

    // Spawn mock RTMP server echoing C1 random payload into S2[8..1536]
    let srv_rx = c2s.clone();
    let srv_tx = Arc::new(Mutex::new(Vec::new()));
    let srv_handle = {
        let s2c_ref = s2c.clone();
        thread::spawn(move || {
            let mut pipe = DuplexPipe {
                rx: srv_rx,
                tx: srv_tx,
            };
            let mut c0c1 = vec![0u8; 1537];
            pipe.read_exact(&mut c0c1).unwrap();
            assert_eq!(c0c1[0], 3);
            let mut s0s1 = vec![0xAAu8; 1537];
            s0s1[0] = 3;
            s2c_ref.lock().unwrap().0.extend_from_slice(&s0s1);

            let mut c2 = vec![0u8; 1536];
            pipe.read_exact(&mut c2).unwrap();
            assert_eq!(&c2[..], &s0s1[1..1537]);

            let mut s2 = vec![0u8; 1536];
            s2[8..1536].copy_from_slice(&c0c1[9..1537]);
            s2c_ref.lock().unwrap().0.extend_from_slice(&s2);
        })
    };

    // Client writer pushes directly into c2s.0
    struct ClientPipe {
        rx: Arc<Mutex<(Vec<u8>, usize)>>,
        tx: Arc<Mutex<(Vec<u8>, usize)>>,
    }
    impl Read for ClientPipe {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            DuplexPipe {
                rx: self.rx.clone(),
                tx: Arc::new(Mutex::new(Vec::new())),
            }
            .read(buf)
        }
    }
    impl Write for ClientPipe {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.tx.lock().unwrap().0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut client_pipe = ClientPipe { rx: s2c, tx: c2s };
    perform_rtmp_handshake(&mut client_pipe).unwrap();
    srv_handle.join().unwrap();

    // Bad S2 echo must be rejected
    let mut bad_server_bytes = vec![3u8];
    bad_server_bytes.extend_from_slice(&[0x11u8; 1536]); // S1
    bad_server_bytes.extend_from_slice(&[0x22u8; 1536]); // corrupted S2
    struct FixedReadWrite {
        r: Cursor<Vec<u8>>,
        w: Vec<u8>,
    }
    impl Read for FixedReadWrite {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(b)
        }
    }
    impl Write for FixedReadWrite {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.w.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut bad_io = FixedReadWrite {
        r: Cursor::new(bad_server_bytes),
        w: Vec::new(),
    };
    assert!(perform_rtmp_handshake(&mut bad_io).is_err());

    // 5. Watch debounce & wired_beats_competitors
    let now = Cell::new(0u64);
    assert_eq!(
        wait_for_interface_changes(
            |t| {
                now.set(now.get() + t as u64);
                false
            },
            || now.get(),
            30_000,
            75,
            250
        ),
        WatchWake::Fallback
    );
    assert_eq!(now.get(), 30_000);

    let mut seq = String::new();
    run_interface_watch(
        false,
        || {
            seq.push('R');
            Ok(())
        },
        || Ok(()),
    )
    .unwrap();
    assert_eq!(seq, "R");

    assert!(wired_beats_competitors(&[25], &[35, 50]));
    assert!(!wired_beats_competitors(&[35], &[25, 50]));
    assert!(!wired_beats_competitors(&[], &[25]));

    // 6. Bootstrap script generation & self-test
    let tmp = tempfile::tempdir().unwrap();
    let sums_path = tmp.path().join("SHA256SUMS");
    let dummy_sha_a = "a".repeat(64);
    let dummy_sha_b = "b".repeat(64);
    let dummy_sha_c = "c".repeat(64);
    let dummy_sha_d = "d".repeat(64);
    fs::write(
        &sums_path,
        format!(
            "{dummy_sha_a}  {BIN_WINDOWS_X64}\n\
             {dummy_sha_b} *{BIN_MACOS_UNIVERSAL}\n\
             {dummy_sha_c}  dist/{BIN_LINUX_X64}\n\
             {dummy_sha_d}  {BIN_LINUX_ARM64}\n"
        ),
    )
    .unwrap();
    let out_boot = tmp.path().join("boot");
    run_render_bootstrap(
        &out_boot,
        &sums_path,
        DEFAULT_REPO,
        Some("ru-direct-2026-12-29-1-1"),
    )
    .unwrap();
    for fname in [
        "install-windows.bat",
        "uninstall-windows.bat",
        "install-macos.command",
        "uninstall-macos.sh",
        "install-linux.sh",
        "uninstall-linux.sh",
    ] {
        let content = fs::read_to_string(out_boot.join(fname)).unwrap();
        assert!(!content.is_empty(), "{fname} empty");
    }
    let win_bat = fs::read_to_string(out_boot.join("install-windows.bat")).unwrap();
    assert!(win_bat.contains(&dummy_sha_a));
    assert!(win_bat.contains("$env:SELF_BAT"));
    assert!(win_bat.contains("set \"WORK=\""));
    assert!(win_bat.contains("/releases/download/ru-direct-2026-12-29-1-1/"));
    assert!(!win_bat.contains("'%~f0'"));
    let win_uninst = fs::read_to_string(out_boot.join("uninstall-windows.bat")).unwrap();
    assert!(win_uninst.contains("set \"WORK=\""));
    assert!(
        fs::read_to_string(out_boot.join("install-macos.command"))
            .unwrap()
            .contains(&dummy_sha_b)
    );
    let lin_sh = fs::read_to_string(out_boot.join("install-linux.sh")).unwrap();
    assert!(lin_sh.contains(&dummy_sha_c));
    assert!(lin_sh.contains("wget -q --https-only"));
    assert!(lin_sh.contains("/releases/download/ru-direct-2026-12-29-1-1/"));

    // Without `--tag`, bootstrap defaults to `/releases/latest/download/`
    let out_boot_latest = tmp.path().join("boot-latest");
    run_render_bootstrap(&out_boot_latest, &sums_path, DEFAULT_REPO, None).unwrap();
    assert!(
        fs::read_to_string(out_boot_latest.join("install-linux.sh"))
            .unwrap()
            .contains("/releases/latest/download/")
    );

    // Systemd ExecStart specifier (`%40` -> `%%40`) and `$` (`$$`) escaping
    let unit_escaped = render_linux_systemd_service(
        "/usr/local/bin/amnezia-route-sync",
        &[
            "--source".to_string(),
            "https://example.test/list_by_%40author.json".to_string(),
            "--state-dir".to_string(),
            "/tmp/dir with $dollar".to_string(),
        ],
    );
    assert!(unit_escaped.contains("https://example.test/list_by_%%40author.json"));
    assert!(unit_escaped.contains("\"/tmp/dir with $$dollar\""));

    let repo_dist_full = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("dist")
        .join("amnezia-ru-direct.json");
    run_self_test(Some(&repo_dist_full.to_string_lossy())).unwrap();
}

#[cfg(windows)]
#[test]
fn windows_isolated_registry_sync_and_wfp_guard_validation() {
    use amnezia_route_sync::platform::windows::WindowsBackend;
    use amnezia_route_sync::platform::windows::to_wide;
    use amnezia_route_sync::platform::windows::wfp::{
        run_guard_self_test_watch, run_guard_validate_config,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
        RegSetValueExW,
    };

    struct RegCleanup(String);
    impl Drop for RegCleanup {
        fn drop(&mut self) {
            let w = to_wide(&self.0);
            unsafe {
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
            }
        }
    }

    let test_reg_root = format!(
        "Software\\AmneziaRouteSyncTest_{}_{}",
        std::process::id(),
        Utc::now().timestamp_millis()
    );
    let _cleanup = RegCleanup(test_reg_root.clone());

    // Seed protected [Servers] key to ensure write & rollback never touch it
    let srv_sub = to_wide(&format!("{test_reg_root}\\Servers"));
    let mut srv_hk: HKEY = std::ptr::null_mut();
    unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            srv_sub.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE,
            std::ptr::null(),
            &mut srv_hk,
            std::ptr::null_mut(),
        );
        let val_name = to_wide("serversList");
        let val_data = to_wide("encrypted-test-payload");
        RegSetValueExW(
            srv_hk,
            val_name.as_ptr(),
            0,
            REG_SZ,
            val_data.as_ptr().cast(),
            (val_data.len() * 2) as u32,
        );
        RegCloseKey(srv_hk);
    }

    let backend = WindowsBackend::with_test_root(&test_reg_root, "5.0.1.5");
    let pre_srv_hash = backend.protected_servers_hash().unwrap();

    // Seed manual user entry in isolated Conf\ExceptSites
    let mut seed_sites = BTreeMap::new();
    seed_sites.insert(
        "my-work.example".to_string(),
        vec!["198.51.100.42".to_string()],
    );
    backend
        .write_and_verify_routing_state(
            &RoutingState {
                sites: seed_sites,
                mode: Some(ROUTE_MODE_VPN_ALL_EXCEPT_SITES),
                enabled: Some(true),
            },
            &pre_srv_hash,
        )
        .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("win_state");
    let list_file = tmp.path().join("routes.json");
    write_valid_import_json(&list_file, &[], &["8.8.8.0/24"]);

    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_file.to_string_lossy().into_owned()),
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();

    let after = backend.read_routing_state().unwrap();
    assert_eq!(after.mode, Some(2));
    assert_eq!(after.enabled, Some(true));
    assert!(after.sites.contains_key("my-work.example"));
    assert!(after.sites.contains_key("8.8.8.0/24"));
    // Windows default includes RFC1918 local subnets
    assert!(after.sites.contains_key("10.0.0.0/8"));
    assert!(after.sites.contains_key("172.16.0.0/12"));
    assert!(after.sites.contains_key("192.168.0.0/16"));
    assert_eq!(backend.protected_servers_hash().unwrap(), pre_srv_hash);

    // Snapshot & raw restore test
    let raw_snap = backend.snapshot_raw_settings().unwrap();
    backend
        .write_and_verify_routing_state(
            &RoutingState {
                sites: BTreeMap::new(),
                mode: Some(2),
                enabled: Some(false),
            },
            &pre_srv_hash,
        )
        .unwrap();
    backend
        .restore_raw_settings(&raw_snap, &pre_srv_hash)
        .unwrap();
    assert_eq!(backend.read_routing_state().unwrap(), after);

    // Legacy PowerShell v2 registry backup (`kind` + `value`) compatibility test (Round 5 P0)
    let after_sites_b64 = raw_snap["values"]["ExceptSites"]["data_b64"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .write_and_verify_routing_state(
            &RoutingState {
                sites: BTreeMap::new(),
                mode: Some(0),
                enabled: Some(false),
            },
            &pre_srv_hash,
        )
        .unwrap();
    let legacy_v2_snap = serde_json::json!({
        "version": 1,
        "values": {
            "ExceptSites": { "present": true, "kind": "Binary", "value": after_sites_b64 },
            "routeMode": { "present": true, "kind": "DWord", "value": "2" },
            "sitesSplitTunnelingEnabled": { "present": true, "kind": "String", "value": "true" }
        }
    });
    backend
        .restore_raw_settings(&legacy_v2_snap, &pre_srv_hash)
        .unwrap();
    assert_eq!(
        backend.read_routing_state().unwrap(),
        after,
        "legacy PowerShell v2 registry snapshot must restore cleanly in Rust v3"
    );

    // WFP Guard config validation & real Win32 interface notification watch self-test
    let guard_cfg = tmp.path().join("programs.txt");
    let current_exe = std::env::current_exe().unwrap();
    let parent_dir = current_exe.parent().unwrap();
    fs::write(
        &guard_cfg,
        format!(
            "A|AmneziaVPN\nP|{}\nD|{}\\\n",
            current_exe.display(),
            parent_dir.to_string_lossy().trim_end_matches('\\')
        ),
    )
    .unwrap();
    run_guard_validate_config(&guard_cfg).unwrap();
    run_guard_self_test_watch().unwrap();

    // Non-ASCII drive prefix before `:\` must return a clean Guard error without UTF-8 byte-slice panic
    let bad_guard_cfg = tmp.path().join("bad-programs.txt");
    fs::write(&bad_guard_cfg, "A|AmneziaVPN\nD|Я:\\Program Files\\App\\\n").unwrap();
    assert!(run_guard_validate_config(&bad_guard_cfg).is_err());
}

#[test]
fn no_restart_fails_immediately_without_deferring_when_amnezia_running() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let list_path = tmp.path().join("list.json");
    write_valid_import_json(&list_path, &[], &["8.8.8.0/24"]);

    let backend = MockBackend::new_ip_only();
    let err = run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_path.to_string_lossy().into_owned()),
            no_restart: true,
            allow_vpn_reconnect: false,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap_err();

    assert!(
        !err.is_deferred(),
        "--no-restart must fail directly instead of returning UpdateDeferred: {err}"
    );
    assert!(
        !state_dir.join("deferred-update.json").exists(),
        "--no-restart must not write deferred-update.json"
    );
    assert!(backend.calls.borrow().is_empty());
}

#[test]
fn apply_deferred_rejects_broad_or_nonpublic_cidrs_and_carves_protected_ips() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let backend = MockBackend::new_ip_only();
    *backend.session.borrow_mut() = SessionState {
        gui_running: false,
        connected: false,
        auto_connect: true,
        server_index: 0,
    };

    let mut base_entries = Vec::with_capacity(70);
    for i in 0..60u32 {
        let o2 = ((i * 2) / 256) as u8 + 136;
        let o3 = ((i * 2) % 256) as u8;
        base_entries.push(format!("5.{o2}.{o3}.0/24"));
    }

    // 1. Reject 0.0.0.0/0, /8 wider than MIN_PREFIXLEN (/12), loopback, and non-canonical RFC1918 subnet
    for bad_cidr in ["0.0.0.0/0", "8.0.0.0/8", "127.0.0.0/24", "192.168.1.0/24"] {
        let mut tampered = base_entries.clone();
        tampered.push(bad_cidr.to_string());
        let doc = serde_json::json!({
            "version": 1,
            "deferred": true,
            "source": "https://example.test/list.json",
            "entries": tampered,
        });
        fs::write(
            state_dir.join("deferred-update.json"),
            serde_json::to_vec_pretty(&doc).unwrap(),
        )
        .unwrap();

        let res = run_sync(
            &backend,
            &SyncOptions {
                apply_deferred: true,
                state_dir: Some(state_dir.clone()),
                ..Default::default()
            },
        );
        assert!(
            res.is_err(),
            "apply-deferred must reject tampered CIDR {bad_cidr}"
        );
        assert!(
            !backend.state.borrow().sites.contains_key(bad_cidr),
            "tampered CIDR {bad_cidr} must never reach routing state"
        );
    }

    // 2. Valid deferred list + protected-ips.json added after deferral -> carves protected IP & preserves RFC1918 local subnets
    let protected_ip: std::net::Ipv4Addr = "5.255.255.77".parse().unwrap();
    fs::write(
        state_dir.join("protected-ips.json"),
        r#"{"protected_ips": ["5.255.255.77"]}"#,
    )
    .unwrap();

    let mut valid_entries = base_entries;
    valid_entries.push("5.255.255.0/24".to_string());
    valid_entries.push("10.0.0.0/8".to_string());
    valid_entries.push("192.168.0.0/16".to_string());
    let valid_doc = serde_json::json!({
        "version": 1,
        "deferred": true,
        "source": "https://example.test/list.json",
        "entries": valid_entries,
    });
    fs::write(
        state_dir.join("deferred-update.json"),
        serde_json::to_vec_pretty(&valid_doc).unwrap(),
    )
    .unwrap();

    run_sync(
        &backend,
        &SyncOptions {
            apply_deferred: true,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();

    assert!(!state_dir.join("deferred-update.json").exists());
    let applied_sites = backend.state.borrow().sites.clone();
    assert!(!applied_sites.contains_key("5.255.255.0/24"));
    assert!(applied_sites.contains_key("5.255.255.76/32"));
    assert!(applied_sites.contains_key("5.255.255.78/31"));
    assert!(applied_sites.contains_key("10.0.0.0/8"));
    assert!(applied_sites.contains_key("192.168.0.0/16"));
    for key in applied_sites.keys() {
        if let Ok(cidr) = amnezia_route_sync::ipv4::Ipv4Cidr::parse_strict(key) {
            assert!(
                !cidr.contains_addr(protected_ip),
                "applied deferred CIDR {cidr} must not cover protected IP {protected_ip}"
            );
        }
    }

    // 3. Reject deferred list covering more than MAX_ADDRESSES (address-space flood via /12 blocks)
    let mut flood_entries = Vec::with_capacity(50);
    for i in 0..45u8 {
        let first = 80 + (i / 16);
        let second = (i % 16) * 16;
        flood_entries.push(format!("{first}.{second}.0.0/12"));
    }
    fs::write(
        state_dir.join("deferred-update.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "deferred": true,
            "source": "https://example.test/flood.json",
            "entries": flood_entries,
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        run_sync(
            &backend,
            &SyncOptions {
                apply_deferred: true,
                state_dir: Some(state_dir.clone()),
                ..Default::default()
            },
        )
        .is_err(),
        "apply-deferred must reject excessive total IPv4 address space"
    );

    // 4. Linux/macOS --with-domains deferred list with 2,200 entries (> 2,000, <= 4,000) applies cleanly
    let mut with_domains_entries = Vec::with_capacity(2210);
    for i in 0..1600u32 {
        with_domains_entries.push(format!("svc-{i}.example.ru"));
    }
    for i in 0..600u32 {
        let o1 = 77 + ((i * 2) / 65536) as u8;
        let o2 = (((i * 2) % 65536) / 256) as u8;
        let o3 = ((i * 2) % 256) as u8;
        with_domains_entries.push(format!("{o1}.{o2}.{o3}.0/24"));
    }
    fs::write(
        state_dir.join("deferred-update.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "deferred": true,
            "source": "https://example.test/full-domains.json",
            "entries": with_domains_entries,
        }))
        .unwrap(),
    )
    .unwrap();
    run_sync(
        &backend,
        &SyncOptions {
            apply_deferred: true,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        backend
            .state
            .borrow()
            .sites
            .contains_key("svc-1599.example.ru")
    );
}

#[test]
fn lite_is_default_for_sync_install_and_startup() {
    use amnezia_route_sync::cli::{Cli, Commands};
    use clap::Parser;

    assert!(SyncOptions::default().lite);
    for command in [None, Some("sync"), Some("install")] {
        let parse = |flags: &[&str]| {
            Cli::try_parse_from(
                ["ars"]
                    .into_iter()
                    .chain(command)
                    .chain(flags.iter().copied()),
            )
        };
        for (flags, lite) in [
            (&[][..], true),
            (&["--lite"][..], true),
            (&["--full"][..], false),
        ] {
            let cli = parse(flags).unwrap();
            let args = match cli.command {
                None => cli.sync_flags,
                Some(Commands::Sync(sync) | Commands::Install { sync, .. }) => sync,
                _ => unreachable!(),
            };
            assert_eq!(args.to_sync_options().lite, lite);
        }
        assert!(parse(&["--lite", "--full"]).is_err());
    }
}

#[test]
fn round4_cli_conflict_bounded_collapse_deferred_replace_all_and_prepared_plan_filtering() {
    use amnezia_route_sync::cli::Cli;
    use amnezia_route_sync::ipv4::collapse_cidrs_bounded;
    use clap::Parser;

    // 1. Top-level flags before subcommands must fail rather than silently drop (#1)
    assert!(Cli::try_parse_from(["amnezia-route-sync", "--dry-run", "sync"]).is_err());
    assert!(Cli::try_parse_from(["amnezia-route-sync", "--lite", "install"]).is_err());
    assert!(Cli::try_parse_from(["amnezia-route-sync", "sync", "--dry-run"]).is_ok());
    assert!(Cli::try_parse_from(["amnezia-route-sync", "--dry-run"]).is_ok());

    // 2. Adjacent /12 networks must NOT merge into /11, so defer -> apply-deferred succeeds (#12)
    let bounded = collapse_cidrs_bounded(
        [
            Ipv4Cidr::parse_strict("5.0.0.0/12").unwrap(),
            Ipv4Cidr::parse_strict("5.16.0.0/12").unwrap(),
        ],
        12,
    );
    assert_eq!(
        bounded
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<String>>(),
        vec!["5.0.0.0/12", "5.16.0.0/12"]
    );

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let list_12 = tmp.path().join("list_12.json");
    write_valid_import_json(&list_12, &[], &["5.0.0.0/12", "5.16.0.0/12"]);

    let backend = MockBackend::new_ip_only();
    // Active VPN -> defers WITH `replace_all: true` (#13)
    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_12.to_string_lossy().into_owned()),
            replace_all: true,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(state_dir.join("deferred-update.json").is_file());
    assert!(
        backend.state.borrow().sites.contains_key("manual.example"),
        "deferred update must not touch manual.example while VPN is running"
    );

    // Stop VPN -> apply_deferred honours persisted replace_all=true AND accepts the two /12s
    *backend.session.borrow_mut() = SessionState {
        gui_running: false,
        connected: false,
        auto_connect: true,
        server_index: 0,
    };
    run_sync(
        &backend,
        &SyncOptions {
            apply_deferred: true,
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!state_dir.join("deferred-update.json").exists());
    assert!(
        !backend.state.borrow().sites.contains_key("manual.example"),
        "persisted replace_all=true in deferred-update.json must remove manual entries on apply-deferred"
    );
    assert!(backend.state.borrow().sites.contains_key("5.0.0.0/12"));
    assert!(backend.state.borrow().sites.contains_key("5.16.0.0/12"));

    // 3. Stale deferred-update.json is purged immediately when a newer direct sync commits or matches (#5)
    *backend.session.borrow_mut() = SessionState {
        gui_running: true,
        connected: true,
        auto_connect: true,
        server_index: 0,
    };
    let list_old = tmp.path().join("list_old.json");
    write_valid_import_json(&list_old, &[], &["8.8.4.0/24"]);
    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_old.to_string_lossy().into_owned()),
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(state_dir.join("deferred-update.json").is_file());

    // Now list_12 is synced again while it ALREADY matches backend.state (`current == desired_state`):
    // stale deferred-update.json from list_old MUST be deleted so next reboot doesn't revert to list_old!
    run_sync(
        &backend,
        &SyncOptions {
            source: Some(list_12.to_string_lossy().into_owned()),
            state_dir: Some(state_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        !state_dir.join("deferred-update.json").exists(),
        "stale deferred-update.json must be deleted when live state matches current sync"
    );

    // 4. Warm DNS cache with extra Full-tier domains -> Lite save_prepared_plan / load_prepared_plan succeeds (#11)
    let cache_path = state_dir.join("dns-cache.json");
    let cache_doc = DnsCacheDoc {
        version: 1,
        updated_at: Utc::now().to_rfc3339(),
        domains: vec![
            "core.example.ru".to_string(),
            "extra-full.example.ru".to_string(),
        ],
        addresses: BTreeMap::from([
            (
                "core.example.ru".to_string(),
                vec!["77.88.55.80".to_string()],
            ),
            (
                "extra-full.example.ru".to_string(),
                vec!["77.88.55.88".to_string()],
            ),
        ]),
        last_known_addresses: BTreeMap::new(),
        complete: true,
    };
    fs::write(&cache_path, json_bytes(&cache_doc).unwrap()).unwrap();

    let lite_list_path = tmp.path().join("lite.json");
    write_valid_import_json(&lite_list_path, &["core.example.ru"], &[]);
    let lite_raw = fs::read_to_string(&lite_list_path).unwrap();
    let lite_parsed = parse_import_list(&lite_raw, "lite.json", &BTreeSet::new()).unwrap();
    let lite_dns = resolve_client_domains(&lite_parsed.domains, &cache_path, 24, 5, 2);
    assert!(lite_dns.cached);
    assert!(!lite_dns.addresses.contains_key("extra-full.example.ru"));

    let prep_path = tmp.path().join("prepared.json");
    let lite_opts = SyncOptions {
        lite: true,
        dns_cache_hours: 24,
        ..Default::default()
    };
    save_prepared_plan(
        &prep_path,
        "lite.json",
        &lite_opts,
        &lite_parsed,
        &lite_dns,
        &BTreeSet::new(),
    )
    .unwrap();
    let (loaded_list, loaded_dns) = load_prepared_plan(
        &prep_path,
        "lite.json",
        &lite_opts,
        &BTreeSet::new(),
        &cache_path,
    )
    .unwrap();
    assert_eq!(loaded_list.domains, vec!["core.example.ru".to_string()]);
    assert_eq!(
        loaded_dns.addresses.get("core.example.ru").unwrap(),
        &vec!["77.88.55.80".to_string()]
    );
}

#[test]
fn claude_cli_entrypoint_resolves_symlinks_and_relative_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg_dir = tmp
        .path()
        .join("lib")
        .join("node_modules")
        .join("@anthropic-ai")
        .join("claude-code");
    fs::create_dir_all(&pkg_dir).unwrap();
    let cli_js = pkg_dir.join("cli.js");
    fs::write(&cli_js, "#!/usr/bin/env node\n").unwrap();
    fs::write(
        pkg_dir.join("package.json"),
        r#"{"name":"@anthropic-ai/claude-code"}"#,
    )
    .unwrap();

    assert!(is_claude_cli_entrypoint(&cli_js.to_string_lossy(), None));
    assert!(!is_claude_cli_entrypoint("--inspect", Some(tmp.path())));

    let other_dir = tmp.path().join("other");
    fs::create_dir_all(&other_dir).unwrap();
    let fake_cli = other_dir.join("cli.js");
    fs::write(&fake_cli, "console.log('not claude')\n").unwrap();
    assert!(!is_claude_cli_entrypoint(&fake_cli.to_string_lossy(), None));

    #[cfg(unix)]
    {
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let sym = bin_dir.join("claude");
        std::os::unix::fs::symlink("../lib/node_modules/@anthropic-ai/claude-code/cli.js", &sym)
            .unwrap();
        // Global npm/Homebrew symlink (e.g. /opt/homebrew/bin/claude)
        assert!(is_claude_cli_entrypoint(&sym.to_string_lossy(), None));
        // Relative path resolved against process cwd
        assert!(is_claude_cli_entrypoint("bin/claude", Some(tmp.path())));
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_corefoundation_preferences_and_exited_pid_isolation_test() {
    use amnezia_route_sync::platform::macos::{
        RawMacScalar, RawMacSnapshot, cf_read_raw_snapshot, cf_read_routing_state,
        cf_write_raw_snapshot, cf_write_routing_state, pid_executable_path,
    };

    let domain = format!(
        "io.github.amnezia-route-sync.test.{}.{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );

    struct CfDomainCleanup(String);
    impl Drop for CfDomainCleanup {
        fn drop(&mut self) {
            let _ = cf_write_raw_snapshot(
                &self.0,
                &RawMacSnapshot {
                    version: 2,
                    sites_present: false,
                    single_string_keys: BTreeSet::new(),
                    raw_mode: None,
                    raw_enabled: None,
                    state: RoutingState {
                        sites: BTreeMap::new(),
                        mode: None,
                        enabled: None,
                    },
                },
            );
            if let Some(home) = std::env::var_os("HOME") {
                let plist_file = PathBuf::from(home)
                    .join("Library")
                    .join("Preferences")
                    .join(format!("{}.plist", self.0));
                let _ = fs::remove_file(plist_file);
            }
        }
    }
    let _cleanup = CfDomainCleanup(domain.clone());

    // 1. Seed both a manual CFString key and a manual CFArray key
    let mut seed_sites = BTreeMap::new();
    seed_sites.insert(
        "manual-single.example".to_string(),
        vec!["198.51.100.10".to_string()],
    );
    seed_sites.insert(
        "manual-array.example".to_string(),
        vec!["198.51.100.20".to_string(), "198.51.100.21".to_string()],
    );
    let mut single_keys = BTreeSet::new();
    single_keys.insert("manual-single.example".to_string());

    let seed_raw = RawMacSnapshot {
        version: 2,
        sites_present: true,
        single_string_keys: single_keys.clone(),
        raw_mode: Some(RawMacScalar::Int32(ROUTE_MODE_VPN_ALL_EXCEPT_SITES)),
        raw_enabled: Some(RawMacScalar::Bool(true)),
        state: RoutingState {
            sites: seed_sites.clone(),
            mode: Some(ROUTE_MODE_VPN_ALL_EXCEPT_SITES),
            enabled: Some(true),
        },
    };
    cf_write_raw_snapshot(&domain, &seed_raw).unwrap();
    assert_eq!(cf_read_raw_snapshot(&domain).unwrap(), seed_raw);

    // 2. Normal cf_write_routing_state adds managed CIDR while preserving manual CFString key type
    let mut updated_sites = seed_sites;
    updated_sites.insert("77.88.0.0/18".to_string(), Vec::new());
    let desired = RoutingState {
        sites: updated_sites,
        mode: Some(ROUTE_MODE_VPN_ALL_EXCEPT_SITES),
        enabled: Some(true),
    };
    cf_write_routing_state(&domain, &desired).unwrap();
    assert_eq!(cf_read_routing_state(&domain).unwrap(), desired);
    let after_raw = cf_read_raw_snapshot(&domain).unwrap();
    assert!(
        after_raw
            .single_string_keys
            .contains("manual-single.example"),
        "manual CFString entry must keep CFString representation in CFPreferences"
    );
    assert!(
        !after_raw
            .single_string_keys
            .contains("manual-array.example")
    );

    // 3. Live PID returns Some(exe), exited PID returns Ok(None) instead of ESRCH error
    let self_exe = pid_executable_path(std::process::id()).unwrap();
    assert!(self_exe.is_some());

    let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    let exited_pid = child.id();
    let _ = child.wait().unwrap();
    assert_eq!(pid_executable_path(exited_pid).unwrap(), None);
}

#[test]
fn round5_analyze_log_attempts_limit_and_startup_disable_app_split_cli() {
    use amnezia_route_sync::cli::{Cli, Commands, StartupCommand};
    use clap::Parser;

    let parsed_att5 =
        Cli::try_parse_from(["amnezia-route-sync", "analyze-log", "--attempts", "5"]).unwrap();
    match parsed_att5.command {
        Some(Commands::AnalyzeLog { logs, attempts, .. }) => {
            assert!(logs.is_empty());
            assert_eq!(attempts, Some(5));
        }
        other => panic!("unexpected command: {other:?}"),
    }
    let parsed_att_all =
        Cli::try_parse_from(["amnezia-route-sync", "analyze-log", "--attempts"]).unwrap();
    match parsed_att_all.command {
        Some(Commands::AnalyzeLog { logs, attempts, .. }) => {
            assert!(logs.is_empty());
            assert_eq!(attempts, Some(0));
        }
        other => panic!("unexpected command: {other:?}"),
    }
    let parsed_startup = Cli::try_parse_from([
        "amnezia-route-sync",
        "startup",
        "install",
        "--disable-app-split",
    ])
    .unwrap();
    match parsed_startup.command {
        Some(Commands::Startup {
            action: StartupCommand::Install {
                disable_app_split, ..
            },
        }) => assert!(disable_app_split),
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn round6_manual_entries_preserved_in_lite_dns_cache_qt_ini_and_nsmb() {
    use amnezia_route_sync::platform::common::{
        SmbPatchOutcome, hash_linux_conf_servers_section, patch_nsmb_conf, unpatch_nsmb_conf,
        wired_beats_optional_competitors,
    };
    use amnezia_route_sync::qt::{patch_qt_ini_section, read_qt_ini_value};
    use amnezia_route_sync::sync::{
        compute_owned_entries, count_manual_entries, merge_desired_sites,
    };

    // 1. User's manual entries (custom IPs + manual domain with saved IPs) are 100% preserved
    // across Full -> Lite transitions and never hijacked into managed-entries!
    let mut current = BTreeMap::from([
        ("198.51.100.7/32".to_string(), Vec::new()),
        (
            "manual.example.org".to_string(),
            vec!["203.0.113.55".to_string()],
        ),
        ("77.88.0.0/18".to_string(), Vec::new()),
        ("95.213.0.0/16".to_string(), Vec::new()),
    ]);
    let prev_full_managed = vec!["77.88.0.0/18".to_string(), "95.213.0.0/16".to_string()];
    assert_eq!(count_manual_entries(&current, &prev_full_managed), 2);

    // Switch to --lite (drops 95.213.0.0/16, keeps 77.88.0.0/18, and even overlaps manual.example.org!)
    let lite_entries = vec!["77.88.0.0/18".to_string(), "manual.example.org".to_string()];
    let snap_addrs = BTreeMap::from([(
        "manual.example.org".to_string(),
        vec!["203.0.113.99".to_string()],
    )]);
    let desired_lite = merge_desired_sites(
        &current,
        &prev_full_managed,
        &lite_entries,
        &snap_addrs,
        false,
    )
    .unwrap();
    let owned_lite = compute_owned_entries(&current, &prev_full_managed, &lite_entries, false);

    // Manual IP kept, manual domain kept WITH USER'S ORIGINAL IP (.55, not overwritten by .99) and NOT hijacked into owned_lite!
    assert!(desired_lite.contains_key("198.51.100.7/32"));
    assert_eq!(
        desired_lite.get("manual.example.org").unwrap(),
        &vec!["203.0.113.55".to_string()]
    );
    assert!(!desired_lite.contains_key("95.213.0.0/16"));
    assert_eq!(owned_lite, vec!["77.88.0.0/18".to_string()]);
    assert_eq!(count_manual_entries(&desired_lite, &owned_lite), 2);

    // Even if a subsequent list drops manual.example.org, it STILL survives because owned_lite never claimed it!
    current = desired_lite;
    let next_entries = vec!["77.88.0.0/18".to_string()];
    let desired_next = merge_desired_sites(
        &current,
        &owned_lite,
        &next_entries,
        &BTreeMap::new(),
        false,
    )
    .unwrap();
    assert!(desired_next.contains_key("manual.example.org"));
    assert!(desired_next.contains_key("198.51.100.7/32"));

    // 2. Per-domain fallback merge in resolve_client_domains (P1-04) & incomplete DNS outage not cached (P1-02)
    let tmp = tempfile::tempdir().unwrap();
    let cache_path = tmp.path().join("dns-cache.json");
    let partial_cache = DnsCacheDoc {
        version: 1,
        updated_at: Utc::now().to_rfc3339(),
        domains: vec!["a.example.ru".to_string(), "b.example.ru".to_string()],
        addresses: BTreeMap::from([
            ("a.example.ru".to_string(), vec!["77.88.55.60".to_string()]),
            ("b.example.ru".to_string(), vec!["77.88.55.61".to_string()]),
        ]),
        // Only a.example.ru is in last_known_addresses — b.example.ru must still inherit fallback from addresses!
        last_known_addresses: BTreeMap::from([(
            "a.example.ru".to_string(),
            vec!["77.88.55.70".to_string()],
        )]),
        complete: false,
    };
    fs::write(&cache_path, json_bytes(&partial_cache).unwrap()).unwrap();
    let empty_res = resolve_client_domains(&[], &cache_path, 6, 1, 1);
    assert_eq!(
        empty_res.previous_addresses.get("a.example.ru").unwrap(),
        &vec!["77.88.55.70".to_string()]
    );
    assert_eq!(
        empty_res.previous_addresses.get("b.example.ru").unwrap(),
        &vec!["77.88.55.61".to_string()]
    );
    // Because complete == false, a non-empty lookup must NOT treat partial_cache as a fresh cache hit
    let retry_res = resolve_client_domains(
        &["nonexistent-test-domain.invalid".to_string()],
        &cache_path,
        6,
        2,
        1,
    );
    assert!(!retry_res.cached);
    assert!(!retry_res.complete);

    // 3. Qt INI section comments (L1, L4) and %5C percent-encoded keys (L2)
    let ini_with_comments = "\
[General]\n\
Conf%5CrouteMode=1\n\
\n\
[Servers] ; protected servers comment\n\
defaultServerIndex=0\n\
\n\
[Conf] ; routing section comment\n\
sitesSplitTunnelingEnabled=false\n";
    assert_eq!(
        read_qt_ini_value(ini_with_comments, "Conf", "routeMode").as_deref(),
        Some("1")
    );
    assert_eq!(
        read_qt_ini_value(ini_with_comments, "Conf", "sitesSplitTunnelingEnabled").as_deref(),
        Some("false")
    );
    let srv_hash_before = hash_linux_conf_servers_section(ini_with_comments);
    assert_ne!(srv_hash_before, hash_linux_conf_servers_section(""));
    let patched_ini = patch_qt_ini_section(
        ini_with_comments,
        "Conf",
        &[
            ("routeMode", Some("2")),
            ("sitesSplitTunnelingEnabled", Some("true")),
        ],
    );
    assert!(!patched_ini.contains("Conf%5CrouteMode"));
    assert_eq!(
        read_qt_ini_value(&patched_ini, "Conf", "routeMode").as_deref(),
        Some("2")
    );
    assert_eq!(
        hash_linux_conf_servers_section(&patched_ini),
        srv_hash_before
    );

    // 4. unpatch_nsmb_conf preserves [default] if the user later added their own setting under it (M8)
    let SmbPatchOutcome::Patched(fresh_nsmb) = patch_nsmb_conf(None) else {
        panic!("expected Patched");
    };
    assert_eq!(unpatch_nsmb_conf(&fresh_nsmb), None);
    let user_extended = format!("{fresh_nsmb}signing_required=no\n");
    let unpatched_user = unpatch_nsmb_conf(&user_extended).expect("must keep user setting");
    assert!(unpatched_user.contains("[default]"));
    assert!(unpatched_user.contains("signing_required=no"));
    assert!(!unpatched_user.contains("mc_on=no"));

    // 5. Unknown competitor metric (None) must NOT satisfy wired_beats_optional_competitors (W17)
    assert!(!wired_beats_optional_competitors(&[25], &[None]));
    assert!(!wired_beats_optional_competitors(&[25], &[Some(35), None]));
    assert!(wired_beats_optional_competitors(
        &[25],
        &[Some(35), Some(50)]
    ));
}

#[cfg(windows)]
#[test]
fn round6_windows_v2_multistring_backup_shapes_and_corrupted_state_recovery() {
    use amnezia_route_sync::platform::windows::WindowsBackend;
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_BINARY, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
        RegSetValueExW,
    };

    let reg_root = format!(
        "Software\\AmneziaRouteSyncTest\\R6_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    struct RegCleanup(String);
    impl Drop for RegCleanup {
        fn drop(&mut self) {
            let mut w: Vec<u16> = self.0.encode_utf16().collect();
            w.push(0);
            unsafe {
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
            }
        }
    }
    let _cleanup = RegCleanup(reg_root.clone());

    let backend = WindowsBackend::with_test_root(reg_root.clone(), "5.1.1.10".to_string());

    // PowerShell 5.1 ConvertTo-Json legacy MultiString shapes: empty `{}` and scalar `"one"` (W1)
    for ms_val in [serde_json::json!({}), serde_json::json!("single-item")] {
        let legacy_snap = serde_json::json!({
            "version": 1,
            "values": {
                "ExceptSites": { "present": false },
                "routeMode": { "present": true, "kind": "DWord", "value": 2 },
                "sitesSplitTunnelingEnabled": { "present": true, "kind": "MultiString", "value": ms_val }
            }
        });
        let pre_hash = backend.protected_servers_hash().unwrap();
        backend
            .restore_raw_settings(&legacy_snap, &pre_hash)
            .unwrap();
    }

    // Undecodable corrupted Conf\ExceptSites in Registry must still recover cleanly from writing journal raw_backup (P1-07)
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let clean_initial = RoutingState {
        sites: BTreeMap::from([("198.51.100.1/32".to_string(), Vec::new())]),
        mode: Some(ROUTE_MODE_VPN_ALL_EXCEPT_SITES),
        enabled: Some(true),
    };
    let pre_hash = backend.protected_servers_hash().unwrap();
    backend
        .write_and_verify_routing_state(&clean_initial, &pre_hash)
        .unwrap();
    let raw_backup = backend.snapshot_raw_settings().unwrap();

    // Corrupt Conf\ExceptSites with undecodable garbage bytes
    let mut conf_w: Vec<u16> = format!("{reg_root}\\Conf").encode_utf16().collect();
    conf_w.push(0);
    let mut ex_w: Vec<u16> = "ExceptSites".encode_utf16().collect();
    ex_w.push(0);
    let mut hk = std::ptr::null_mut();
    unsafe {
        assert_eq!(
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                conf_w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hk,
                std::ptr::null_mut()
            ),
            0
        );
        let bad = b"CORRUPTED_QT_VARIANT";
        assert_eq!(
            RegSetValueExW(
                hk,
                ex_w.as_ptr(),
                0,
                REG_BINARY,
                bad.as_ptr(),
                bad.len() as u32
            ),
            0
        );
        RegCloseKey(hk);
    }
    assert!(backend.read_routing_state().is_err());

    let journal = serde_json::json!({
        "version": 1,
        "phase": "writing",
        "session": {
            "gui_running": false,
            "connected": false,
            "auto_connect": false,
            "server_index": 0
        },
        "raw_backup": raw_backup,
        "previous_state": clean_initial,
        "desired_state": clean_initial,
        "previous_managed": [],
        "desired_managed": [],
        "protected_hash": pre_hash
    });
    fs::write(
        state_dir.join(backend.journal_filename()),
        json_bytes(&journal).unwrap(),
    )
    .unwrap();

    let rec_opts = SyncOptions {
        recover_only: true,
        state_dir: Some(state_dir.clone()),
        ..Default::default()
    };
    run_sync(&backend, &rec_opts).unwrap();
    assert!(!state_dir.join(backend.journal_filename()).exists());
    assert_eq!(backend.read_routing_state().unwrap(), clean_initial);
}
