use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::ptr;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use socket2::{Domain, Protocol, Socket, Type};
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetIpForwardTable2, GetIpInterfaceEntry, IF_TYPE_ETHERNET_CSMACD,
    IF_TYPE_IEEE80211, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IP_UNICAST_IF, IPPROTO_IP, SOCKADDR_IN, WSAEACCES, setsockopt,
};

use crate::error::{AppError, Result};
use crate::ipv4::is_global_ipv4;
use crate::platform::common::perform_rtmp_handshake;
use crate::sync::YOUTUBE_INGEST_DOMAINS;
use crate::util::build_tls_client_config;

#[derive(Debug, Clone)]
struct DirectInterface {
    index: u32,
    alias: String,
    address: Ipv4Addr,
    metric: u32,
}

#[derive(Debug, Clone)]
pub struct IngestProbeRow {
    pub server: String,
    pub address: String,
    pub path_mode: &'static str,
    pub local_address: String,
    pub stage: &'static str,
    pub result: &'static str,
    pub detail: String,
}

unsafe fn wide_ptr_to_string(ptr_w: *const u16) -> String {
    if ptr_w.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while unsafe { *ptr_w.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr_w, len) };
    String::from_utf16_lossy(slice)
}

fn find_direct_physical_interface(override_index: u32) -> Result<DirectInterface> {
    let mut buf_len: u32 = 32_768;
    let mut buffer = vec![0u8; buf_len as usize];
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut last_rc = ERROR_BUFFER_OVERFLOW;
    for attempt in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_len,
            )
        };
        last_rc = rc;
        if rc != ERROR_BUFFER_OVERFLOW || attempt == 2 {
            break;
        }
        buffer.resize(buf_len as usize, 0);
    }
    if last_rc == ERROR_NO_DATA {
        return Err(AppError::Update(
            "Не найден активный физический IPv4-адаптер (Ethernet/Wi-Fi).".to_string(),
        ));
    }
    if last_rc != NO_ERROR {
        return Err(AppError::Update(format!(
            "GetAdaptersAddresses завершился с кодом {last_rc}"
        )));
    }

    let mut physical = Vec::new();
    let mut cur = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        let adapter = unsafe { &*cur };
        if adapter.OperStatus == IfOperStatusUp
            && matches!(adapter.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
        {
            let friendly = unsafe { wide_ptr_to_string(adapter.FriendlyName) };
            let desc = unsafe { wide_ptr_to_string(adapter.Description) };
            let low = format!("{friendly} {desc}").to_ascii_lowercase();
            let is_virtual = [
                "wireguard",
                "amnezia",
                "wintun",
                "hyper-v",
                "vethernet",
                "virtual",
                "vmware",
                "virtualbox",
                "tap-windows",
            ]
            .iter()
            .any(|k| low.contains(k));
            if !is_virtual {
                let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
                let mut ipv4 = None;
                let mut uni = adapter.FirstUnicastAddress;
                while !uni.is_null() {
                    let u_ref = unsafe { &*uni };
                    if !u_ref.Address.lpSockaddr.is_null() {
                        let sa = unsafe { &*u_ref.Address.lpSockaddr };
                        if sa.sa_family == AF_INET {
                            let sin = unsafe { &*(u_ref.Address.lpSockaddr.cast::<SOCKADDR_IN>()) };
                            let ip =
                                Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                            let oct = ip.octets();
                            if oct[0] != 127 && oct[0] != 0 && !(oct[0] == 169 && oct[1] == 254) {
                                ipv4 = Some(ip);
                                break;
                            }
                        }
                    }
                    uni = u_ref.Next;
                }
                if let Some(addr) = ipv4 {
                    physical.push((if_index, friendly, addr));
                }
            }
        }
        cur = adapter.Next;
    }

    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) } != NO_ERROR || table_ptr.is_null() {
        return Err(AppError::Update(
            "Не удалось прочитать таблицу маршрутов IPv4".to_string(),
        ));
    }

    let mut candidates = Vec::new();
    unsafe {
        let table = &*table_ptr;
        let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
        for &(idx, ref alias, addr) in &physical {
            if override_index > 0 && idx != override_index {
                continue;
            }
            let mut ip_row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            ip_row.Family = AF_INET;
            ip_row.InterfaceIndex = idx;
            if GetIpInterfaceEntry(&mut ip_row) != NO_ERROR {
                continue;
            }
            for r in rows {
                if r.InterfaceIndex == idx
                    && r.DestinationPrefix.PrefixLength == 0
                    && r.DestinationPrefix.Prefix.si_family == AF_INET
                {
                    candidates.push(DirectInterface {
                        index: idx,
                        alias: alias.clone(),
                        address: addr,
                        metric: ip_row.Metric.saturating_add(r.Metric),
                    });
                }
            }
        }
        FreeMibTable(table_ptr.cast());
    }

    candidates.sort_by_key(|c| (c.metric, c.index));
    candidates.into_iter().next().ok_or_else(|| {
        AppError::Update(
            "Не найден активный физический интерфейс с IPv4 default route. При необходимости задайте --direct-interface-index."
                .to_string(),
        )
    })
}

fn probe_single_rtmps(
    hostname: &str,
    address: Ipv4Addr,
    direct: Option<&DirectInterface>,
    timeout: Duration,
) -> IngestProbeRow {
    let path_mode = if direct.is_some() { "Direct" } else { "System" };
    let deadline = Instant::now() + timeout;
    let mut stage = "TCP";
    let mut local_addr_str = String::new();

    let mut run = || -> std::result::Result<(), (i32, String)> {
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .map_err(|e| (e.raw_os_error().unwrap_or(0), e.to_string()))?;

        if let Some(d) = direct {
            use std::os::windows::io::AsRawSocket;
            // Windows IP_UNICAST_IF принимает индекс интерфейса в сетевом порядке байт (big-endian).
            let idx_be: u32 = d.index.to_be();
            let rc = unsafe {
                setsockopt(
                    sock.as_raw_socket() as usize,
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    (&idx_be as *const u32).cast::<u8>(),
                    std::mem::size_of::<u32>() as i32,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err((err.raw_os_error().unwrap_or(0), err.to_string()));
            }
            let bind_addr = SocketAddrV4::new(d.address, 0);
            sock.bind(&bind_addr.into())
                .map_err(|e| (e.raw_os_error().unwrap_or(0), e.to_string()))?;
        }

        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err((0, "TCP timeout".to_string()));
        }
        let target = SocketAddr::V4(SocketAddrV4::new(address, 443));
        sock.connect_timeout(&target.into(), rem)
            .map_err(|e| (e.raw_os_error().unwrap_or(0), e.to_string()))?;

        let tcp: TcpStream = sock.into();
        if let Ok(loc) = tcp.local_addr() {
            local_addr_str = loc.ip().to_string();
        }

        stage = "TLS";
        let rem_tls = deadline.saturating_duration_since(Instant::now());
        if rem_tls.is_zero() {
            return Err((0, "TLS timeout".to_string()));
        }
        let _ = tcp.set_read_timeout(Some(rem_tls));
        let _ = tcp.set_write_timeout(Some(rem_tls));

        let tls_cfg = build_tls_client_config();
        let sni = ServerName::try_from(hostname.to_string())
            .map_err(|e| (0, format!("Invalid SNI: {e}")))?;
        let conn = rustls::ClientConnection::new(tls_cfg, sni).map_err(|e| (0, e.to_string()))?;
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);

        // Форсируем завершение TLS handshake до этапа RTMP
        while tls_stream.conn.is_handshaking() {
            tls_stream
                .conn
                .complete_io(&mut tls_stream.sock)
                .map_err(|e| (e.raw_os_error().unwrap_or(0), e.to_string()))?;
        }

        stage = "RTMP";
        let rem_rtmp = deadline.saturating_duration_since(Instant::now());
        if rem_rtmp.is_zero() {
            return Err((0, "RTMP timeout".to_string()));
        }
        let _ = tls_stream.sock.set_read_timeout(Some(rem_rtmp));
        let _ = tls_stream.sock.set_write_timeout(Some(rem_rtmp));

        perform_rtmp_handshake(&mut tls_stream).map_err(|e| (0, e.to_string()))?;
        Ok(())
    };

    match run() {
        Ok(()) => IngestProbeRow {
            server: hostname.to_string(),
            address: address.to_string(),
            path_mode,
            local_address: local_addr_str,
            stage: "RTMP",
            result: "OK",
            detail: "TLS + RTMP handshake; upload bitrate not tested".to_string(),
        },
        Err((os_code, msg)) => {
            let res_label = if os_code == WSAEACCES {
                "LocalAccessDenied"
            } else {
                "Failed"
            };
            IngestProbeRow {
                server: hostname.to_string(),
                address: address.to_string(),
                path_mode,
                local_address: local_addr_str,
                stage,
                result: res_label,
                detail: msg,
            }
        }
    }
}

/// Возвращает `Ok(true)`, если хотя бы одна проба `Direct` прошла (`exit 0`),
/// или `Ok(false)`, если ни одна прямая проба не прошла (`exit 2`).
pub fn run_youtube_ingest_probe(direct_interface_index: u32) -> Result<bool> {
    let direct = find_direct_physical_interface(direct_interface_index)?;
    println!(
        "Прямые пробы: {}, index {}. VPN и маршруты не изменяются.",
        direct.alias, direct.index
    );

    let total_deadline = Instant::now() + Duration::from_secs(30);
    let mut rows = Vec::new();
    for domain in YOUTUBE_INGEST_DOMAINS {
        if Instant::now() >= total_deadline {
            break;
        }
        let mut addrs_v4 = BTreeSet::new();
        if let Ok(iter) = (domain, 443u16).to_socket_addrs() {
            for sa in iter {
                if let IpAddr::V4(v4) = sa.ip() {
                    if is_global_ipv4(v4) {
                        addrs_v4.insert(v4);
                    }
                }
            }
        }
        if addrs_v4.is_empty() {
            rows.push(IngestProbeRow {
                server: domain.to_string(),
                address: String::new(),
                path_mode: "Direct",
                local_address: String::new(),
                stage: "DNS",
                result: "Failed",
                detail: "Нет публичных IPv4".to_string(),
            });
            continue;
        }

        for ip in addrs_v4.into_iter().take(2) {
            rows.push(probe_single_rtmps(
                domain,
                ip,
                Some(&direct),
                Duration::from_secs(4),
            ));
            rows.push(probe_single_rtmps(domain, ip, None, Duration::from_secs(4)));
        }
    }

    println!(
        "{:<24} {:<16} {:<8} {:<16} {:<6} Result",
        "Server", "Address", "Path", "LocalAddress", "Stage"
    );
    println!("{}", "-".repeat(86));
    for r in &rows {
        println!(
            "{:<24} {:<16} {:<8} {:<16} {:<6} {}",
            r.server, r.address, r.path_mode, r.local_address, r.stage, r.result
        );
    }
    for r in rows.iter().filter(|r| r.result != "OK") {
        println!("{} {} {}: {}", r.server, r.address, r.path_mode, r.detail);
    }
    if rows.iter().any(|r| r.result == "LocalAccessDenied") {
        eprintln!(
            "ПРЕДУПРЕЖДЕНИЕ: 10013: локальный запрет Windows/WFP/KillSwitch. Это не подтверждает блокировку у провайдера."
        );
    }
    println!(
        "System — текущий маршрут Windows, он может идти через VPN или напрямую. Direct принудительно использует физический интерфейс."
    );
    println!(
        "Проверены до двух IPv4 на сервер, TLS и RTMP handshake. Нужен закрытый тест OBS с целевым битрейтом 10–15 минут."
    );

    let any_direct_ok = rows
        .iter()
        .any(|r| r.path_mode == "Direct" && r.result == "OK");
    Ok(any_direct_ok)
}
