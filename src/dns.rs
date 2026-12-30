use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;

use crate::error::{AppError, Result};
use crate::util::{USER_AGENT, build_tls_client_config, http_agent};

pub const DOH_RESOLVERS: &[(&str, &str)] = &[
    ("dns.google", "/resolve"),
    ("dns.google", "/resolve?edns_client_subnet=77.88.8.0/24"),
    ("dns.google", "/resolve?edns_client_subnet=95.84.128.0/24"),
    ("cloudflare-dns.com", "/dns-query"),
];

pub const DOT_SERVERS: &[&str] = &["77.88.8.8", "77.88.8.1"];
pub const DOT_HOSTNAME: &str = "common.dot.dns.yandex.net";
pub const UDP_RESOLVERS: &[&str] = &["77.88.8.8", "77.88.8.1"];

pub const QUERIES_PER_RESOLVER: usize = 2;
pub const TIMEOUT: Duration = Duration::from_secs(4);
pub const RETRIES: usize = 2;
pub const RETRY_PAUSE_MS: u64 = 300;
pub const WORKERS: usize = 64;
pub const MAX_DOH_BYTES: usize = 65_536;
pub const UDP_BREAKER: usize = 200;
pub const PROBE_DOMAIN: &str = "ya.ru";

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const CLASS_IN: u16 = 1;
pub const NOERROR: u16 = 0;
pub const NXDOMAIN: u16 = 3;
const MAX_POINTER_JUMPS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsStatus {
    Ok,
    Empty,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub status: DnsStatus,
    pub addresses: Vec<String>,
}

impl DnsAnswer {
    pub fn fail() -> Self {
        Self {
            status: DnsStatus::Fail,
            addresses: Vec::new(),
        }
    }

    pub fn empty() -> Self {
        Self {
            status: DnsStatus::Empty,
            addresses: Vec::new(),
        }
    }

    pub fn ok(addresses: Vec<String>) -> Self {
        if addresses.is_empty() {
            Self::empty()
        } else {
            Self {
                status: DnsStatus::Ok,
                addresses,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsPacketError {
    Mismatch(&'static str),
    Malformed(String),
    Transient(String),
}

pub fn random_query_id() -> u16 {
    let mut buf = [0u8; 2];
    let _ = getrandom::getrandom(&mut buf);
    u16::from_be_bytes(buf)
}

pub fn build_query(name: &str, query_id: u16) -> std::result::Result<Vec<u8>, DnsPacketError> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&query_id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(DnsPacketError::Malformed(format!(
            "некорректная длина имени {name:?}"
        )));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(DnsPacketError::Malformed(format!(
                "некорректная метка в {name:?}"
            )));
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&TYPE_A.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(packet)
}

pub fn read_name(
    payload: &[u8],
    mut offset: usize,
) -> std::result::Result<(String, usize), DnsPacketError> {
    let mut labels = Vec::new();
    let mut end: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        let Some(&length) = payload.get(offset) else {
            return Err(DnsPacketError::Malformed(
                "имя выходит за пределы пакета".to_string(),
            ));
        };
        if (length & 0xC0) == 0xC0 {
            let Some(&low) = payload.get(offset + 1) else {
                return Err(DnsPacketError::Malformed(
                    "обрезанный указатель сжатия".to_string(),
                ));
            };
            if end.is_none() {
                end = Some(offset + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(DnsPacketError::Malformed(
                    "цикл указателей сжатия".to_string(),
                ));
            }
            offset = (((length & 0x3F) as usize) << 8) | (low as usize);
            continue;
        }
        if (length & 0xC0) != 0 {
            return Err(DnsPacketError::Malformed(
                "зарезервированный тип метки".to_string(),
            ));
        }
        offset += 1;
        if length == 0 {
            break;
        }
        let len = length as usize;
        let Some(slice) = payload.get(offset..offset + len) else {
            return Err(DnsPacketError::Malformed(
                "метка выходит за пределы пакета".to_string(),
            ));
        };
        let raw_label = String::from_utf8_lossy(slice).to_ascii_lowercase();
        labels.push(raw_label.replace('\\', "\\\\").replace('.', "\\."));
        offset += len;
        let current_len: usize = labels
            .iter()
            .map(|l| l.replace("\\.", ".").replace("\\\\", "\\").len())
            .sum::<usize>()
            + labels.len().saturating_sub(1);
        if current_len > 253 {
            return Err(DnsPacketError::Malformed(
                "имя превышает максимальную длину RFC 1035 (253 байта)".to_string(),
            ));
        }
    }

    Ok((labels.join("."), end.unwrap_or(offset)))
}

pub fn parse_dns_response(
    payload: &[u8],
    query_id: u16,
    name: &str,
) -> std::result::Result<(u16, Vec<String>), DnsPacketError> {
    if payload.len() < 12 {
        return Err(DnsPacketError::Malformed(
            "ответ короче заголовка".to_string(),
        ));
    }
    let ident = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);

    if ident != query_id || (flags & 0x8000) == 0 || (flags & 0x7800) != 0 {
        return Err(DnsPacketError::Mismatch("чужой пакет"));
    }
    if (flags & 0x0200) != 0 {
        return Err(DnsPacketError::Malformed("ответ обрезан (TC)".to_string()));
    }

    if qdcount != 1 {
        return Err(DnsPacketError::Mismatch(
            "пустая или некорректная секция вопроса",
        ));
    }
    let wanted = name.trim_end_matches('.').to_ascii_lowercase();
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (question, next) = read_name(payload, offset)?;
        if question != wanted {
            return Err(DnsPacketError::Mismatch("ответ на другой вопрос"));
        }
        if next + 4 > payload.len() {
            return Err(DnsPacketError::Malformed(
                "вопрос выходит за пределы пакета".to_string(),
            ));
        }
        let qtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
        let qclass = u16::from_be_bytes([payload[next + 2], payload[next + 3]]);
        if qtype != TYPE_A || qclass != CLASS_IN {
            return Err(DnsPacketError::Mismatch("ответ на другой тип вопроса"));
        }
        offset = next + 4;
    }

    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut a_records: Vec<(String, Ipv4Addr)> = Vec::new();

    for _ in 0..ancount {
        let (owner, next) = read_name(payload, offset)?;
        if next + 10 > payload.len() {
            return Err(DnsPacketError::Malformed(
                "обрезанная запись ответа".to_string(),
            ));
        }
        let rtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
        let rclass = u16::from_be_bytes([payload[next + 2], payload[next + 3]]);
        let rdlen = u16::from_be_bytes([payload[next + 8], payload[next + 9]]) as usize;
        let start = next + 10;
        offset = start + rdlen;
        if offset > payload.len() {
            return Err(DnsPacketError::Malformed(
                "данные записи выходят за пределы пакета".to_string(),
            ));
        }
        if rclass != CLASS_IN {
            continue;
        }
        if rtype == TYPE_CNAME {
            let (target, end_off) = read_name(payload, start)?;
            if end_off != offset {
                return Err(DnsPacketError::Malformed(
                    "некорректная длина CNAME RDATA".to_string(),
                ));
            }
            cnames.push((owner, target));
        } else if rtype == TYPE_A && rdlen == 4 {
            let ip = Ipv4Addr::new(
                payload[start],
                payload[start + 1],
                payload[start + 2],
                payload[start + 3],
            );
            a_records.push((owner, ip));
        }
    }

    let mut chain: HashSet<String> = HashSet::new();
    chain.insert(wanted);
    loop {
        let mut expanded = false;
        for (owner, target) in &cnames {
            if chain.contains(owner) && !chain.contains(target) {
                chain.insert(target.clone());
                expanded = true;
            }
        }
        if !expanded {
            break;
        }
    }

    let addresses: Vec<String> = a_records
        .into_iter()
        .filter(|(owner, _)| chain.contains(owner))
        .map(|(_, ip)| ip.to_string())
        .collect();

    Ok((flags & 0x000F, addresses))
}

pub fn udp_query(
    server: &str,
    name: &str,
) -> std::result::Result<(u16, Vec<String>), DnsPacketError> {
    let query_id = random_query_id();
    let packet = build_query(name, query_id)?;
    let addr: SocketAddr = format!("{server}:53")
        .parse()
        .map_err(|e| DnsPacketError::Malformed(format!("{e}")))?;

    let sock = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| DnsPacketError::Transient(format!("{server}: {e}")))?;
    sock.connect(addr)
        .map_err(|e| DnsPacketError::Transient(format!("{server}: {e}")))?;
    sock.send(&packet)
        .map_err(|e| DnsPacketError::Transient(format!("{server}: {e}")))?;

    let deadline = Instant::now() + TIMEOUT;
    let mut buf = [0u8; 4096];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(DnsPacketError::Transient(format!("{server}: таймаут")));
        }
        let _ = sock.set_read_timeout(Some(deadline - now));
        let size = sock
            .recv(&mut buf)
            .map_err(|e| DnsPacketError::Transient(format!("{server}: {e}")))?;
        match parse_dns_response(&buf[..size], query_id, name) {
            Ok(res) => return Ok(res),
            Err(DnsPacketError::Mismatch(_)) => continue,
            Err(other) => return Err(other),
        }
    }
}

type DotStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

thread_local! {
    static DOH_AGENT: ureq::Agent = http_agent(4);
    static DOT_POOL: RefCell<HashMap<(String, String), DotStream>> = RefCell::new(HashMap::new());
}

fn open_dot_stream(server: &str, hostname: &str) -> std::result::Result<DotStream, DnsPacketError> {
    let addr: SocketAddr = format!("{server}:853")
        .parse()
        .map_err(|e| DnsPacketError::Malformed(format!("{e}")))?;
    let tcp = TcpStream::connect_timeout(&addr, TIMEOUT)
        .map_err(|e| DnsPacketError::Transient(format!("{server}: {e}")))?;
    let _ = tcp.set_read_timeout(Some(TIMEOUT));
    let _ = tcp.set_write_timeout(Some(TIMEOUT));

    let config = build_tls_client_config();
    let server_name = ServerName::try_from(hostname.to_string())
        .map_err(|e| DnsPacketError::Malformed(format!("{e}")))?;
    let conn = rustls::ClientConnection::new(config, server_name)
        .map_err(|e| DnsPacketError::Transient(format!("{server}: {e}")))?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

pub fn dot_query(
    server: &str,
    server_hostname: &str,
    name: &str,
) -> std::result::Result<(u16, Vec<String>), DnsPacketError> {
    let query_id = random_query_id();
    let payload = build_query(name, query_id)?;
    let mut frame = Vec::with_capacity(2 + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&payload);

    let pool_key = (server.to_string(), server_hostname.to_string());
    DOT_POOL.with(|pool| {
        let mut map = pool.borrow_mut();
        if !map.contains_key(&pool_key) {
            let stream = open_dot_stream(server, server_hostname)?;
            map.insert(pool_key.clone(), stream);
        }
        let result = (|| -> std::result::Result<(u16, Vec<String>), DnsPacketError> {
            let deadline = std::time::Instant::now() + TIMEOUT;
            let stream = map.get_mut(&pool_key).unwrap();
            let _ = stream.get_ref().set_read_timeout(Some(TIMEOUT));
            let _ = stream.get_ref().set_write_timeout(Some(TIMEOUT));
            stream
                .write_all(&frame)
                .and_then(|_| stream.flush())
                .map_err(|e| DnsPacketError::Transient(format!("{server}: {e}")))?;

            loop {
                let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                    return Err(DnsPacketError::Transient(format!(
                        "{server}: истёк таймаут DoT"
                    )));
                };
                if rem.is_zero() {
                    return Err(DnsPacketError::Transient(format!(
                        "{server}: истёк таймаут DoT"
                    )));
                }
                let _ = stream.get_ref().set_read_timeout(Some(rem));
                let mut hdr = [0u8; 2];
                stream
                    .read_exact(&mut hdr)
                    .map_err(|e| DnsPacketError::Transient(format!("{server}: {e}")))?;
                let len = u16::from_be_bytes(hdr) as usize;
                if len == 0 || len > MAX_DOH_BYTES {
                    return Err(DnsPacketError::Malformed(format!(
                        "{server}: некорректная длина ответа DoT {len}"
                    )));
                }
                let mut body = vec![0u8; len];
                stream
                    .read_exact(&mut body)
                    .map_err(|e| DnsPacketError::Transient(format!("{server}: {e}")))?;
                match parse_dns_response(&body, query_id, name) {
                    Ok(res) => return Ok(res),
                    Err(DnsPacketError::Mismatch(_)) => continue,
                    Err(other) => return Err(other),
                }
            }
        })();

        if result.is_err() {
            map.remove(&pool_key);
        }
        result
    })
}

fn percent_encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn doh_query(
    host: &str,
    path: &str,
    name: &str,
) -> std::result::Result<(u16, Vec<String>), DnsPacketError> {
    let sep = if path.contains('?') { '&' } else { '?' };
    let url = format!(
        "https://{host}{path}{sep}name={}&type=A",
        percent_encode_query(name)
    );
    DOH_AGENT.with(|agent| {
        let resp = agent
            .get(&url)
            .set("Accept", "application/dns-json")
            .set("User-Agent", USER_AGENT)
            .call()
            .map_err(|e| DnsPacketError::Transient(format!("{host}: {e}")))?;
        if resp.status() != 200 {
            return Err(DnsPacketError::Transient(format!(
                "{host}: HTTP {}",
                resp.status()
            )));
        }
        let mut body = Vec::new();
        resp.into_reader()
            .take((MAX_DOH_BYTES + 1) as u64)
            .read_to_end(&mut body)
            .map_err(|e| DnsPacketError::Transient(format!("{host}: {e}")))?;
        if body.len() > MAX_DOH_BYTES {
            return Err(DnsPacketError::Transient(format!(
                "{host}: ответ больше {MAX_DOH_BYTES} байт"
            )));
        }
        let doc: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| DnsPacketError::Malformed(format!("{host}: {e}")))?;
        let Some(status) = doc
            .get("Status")
            .and_then(|v| v.as_u64())
            .and_then(|n| u16::try_from(n).ok())
        else {
            return Err(DnsPacketError::Malformed(format!(
                "{host}: нет Status в ответе"
            )));
        };
        if doc.get("TC").and_then(|v| v.as_bool()) == Some(true) {
            return Err(DnsPacketError::Malformed(format!(
                "{host}: ответ DoH обрезан (TC)"
            )));
        }
        let wanted = name.trim_end_matches('.').to_ascii_lowercase();
        let mut cnames: Vec<(String, String)> = Vec::new();
        let mut a_records: Vec<(String, Ipv4Addr)> = Vec::new();
        if let Some(arr) = doc.get("Answer").and_then(|v| v.as_array()) {
            for rec in arr {
                let owner = rec
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
                    .unwrap_or_else(|| wanted.clone());
                let rtype = rec.get("type").and_then(|v| v.as_u64());
                if rtype == Some(TYPE_CNAME as u64) {
                    if let Some(data_str) = rec.get("data").and_then(|v| v.as_str()) {
                        cnames.push((owner, data_str.trim_end_matches('.').to_ascii_lowercase()));
                    }
                } else if rtype == Some(TYPE_A as u64) {
                    if let Some(data_str) = rec.get("data").and_then(|v| v.as_str()) {
                        if let Ok(ip) = data_str.parse::<Ipv4Addr>() {
                            a_records.push((owner, ip));
                        }
                    }
                }
            }
        }
        let mut chain: HashSet<String> = HashSet::new();
        chain.insert(wanted);
        loop {
            let mut expanded = false;
            for (owner, target) in &cnames {
                if chain.contains(owner) && !chain.contains(target) {
                    chain.insert(target.clone());
                    expanded = true;
                }
            }
            if !expanded {
                break;
            }
        }
        let addresses: Vec<String> = a_records
            .into_iter()
            .filter(|(owner, _)| chain.contains(owner))
            .map(|(_, ip)| ip.to_string())
            .collect();
        Ok((status, addresses))
    })
}

#[derive(Debug, Clone)]
pub enum ResolverBackend {
    Doh {
        host: &'static str,
        path: &'static str,
    },
    Dot {
        servers: &'static [&'static str],
        hostname: &'static str,
    },
    Udp {
        servers: &'static [&'static str],
    },
}

pub struct Resolver {
    pub label: String,
    pub backend: ResolverBackend,
    enabled: AtomicBool,
    failures: AtomicUsize,
}

impl Resolver {
    pub fn new(label: impl Into<String>, backend: ResolverBackend) -> Self {
        Self {
            label: label.into(),
            backend,
            enabled: AtomicBool::new(true),
            failures: AtomicUsize::new(0),
        }
    }

    pub fn is_encrypted(&self) -> bool {
        matches!(
            self.backend,
            ResolverBackend::Doh { .. } | ResolverBackend::Dot { .. }
        )
    }

    pub fn is_doh(&self) -> bool {
        matches!(self.backend, ResolverBackend::Doh { .. })
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn disable(&self) {
        self.enabled.store(false, Ordering::Relaxed);
    }

    fn query_once(
        &self,
        name: &str,
        round: usize,
    ) -> std::result::Result<(u16, Vec<String>), DnsPacketError> {
        match self.backend {
            ResolverBackend::Doh { host, path } => doh_query(host, path, name),
            ResolverBackend::Dot { servers, hostname } => {
                dot_query(servers[round % servers.len()], hostname, name)
            }
            ResolverBackend::Udp { servers } => udp_query(servers[round % servers.len()], name),
        }
    }

    fn record(&self, success: bool) {
        if self.is_doh() {
            return;
        }
        if success {
            self.failures.store(0, Ordering::Relaxed);
        } else {
            let count = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
            if count >= UDP_BREAKER && self.enabled.swap(false, Ordering::Relaxed) {
                eprintln!(
                    "ПРЕДУПРЕЖДЕНИЕ: {} не отвечает, дальше без него",
                    self.label
                );
            }
        }
    }

    pub fn ask(&self, name: &str, round: usize) -> (DnsStatus, Vec<String>) {
        self.ask_with(name, round, |n, r| self.query_once(n, r))
    }

    pub fn ask_with<F>(&self, name: &str, round: usize, mut query_fn: F) -> (DnsStatus, Vec<String>)
    where
        F: FnMut(&str, usize) -> std::result::Result<(u16, Vec<String>), DnsPacketError>,
    {
        for attempt in 0..=RETRIES {
            if !self.is_enabled() {
                return (DnsStatus::Fail, Vec::new());
            }
            if attempt > 0 {
                thread::sleep(Duration::from_millis(RETRY_PAUSE_MS * (attempt as u64)));
            }
            let Ok((rcode, addresses)) = query_fn(name, round.wrapping_add(attempt)) else {
                continue;
            };
            if rcode == NOERROR {
                self.record(true);
                let status = if addresses.is_empty() {
                    DnsStatus::Empty
                } else {
                    DnsStatus::Ok
                };
                return (status, addresses);
            }
            if rcode == NXDOMAIN {
                self.record(true);
                return (DnsStatus::Empty, Vec::new());
            }
        }
        self.record(false);
        (DnsStatus::Fail, Vec::new())
    }

    pub fn resolve(&self, name: &str) -> DnsAnswer {
        let mut statuses = Vec::with_capacity(QUERIES_PER_RESOLVER);
        let mut addresses = BTreeSet::new();
        for round in 0..QUERIES_PER_RESOLVER {
            let (status, found) = self.ask(name, round);
            statuses.push(status);
            for ip in found {
                addresses.insert(ip);
            }
            if status == DnsStatus::Empty || (status == DnsStatus::Fail && self.is_doh()) {
                break;
            }
        }
        let collected: Vec<String> = addresses.into_iter().collect();
        let answers: Vec<DnsAnswer> = statuses
            .into_iter()
            .map(|st| DnsAnswer {
                status: st,
                addresses: collected.clone(),
            })
            .collect();
        merge_answers(&answers)
    }
}

pub fn merge_answers(answers: &[DnsAnswer]) -> DnsAnswer {
    let mut ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
    let mut definitive = false;
    for ans in answers {
        for raw in &ans.addresses {
            if let Ok(ip) = raw.parse::<Ipv4Addr>() {
                ips.insert(ip);
            }
        }
        if ans.status != DnsStatus::Fail {
            definitive = true;
        }
    }
    if !ips.is_empty() {
        DnsAnswer {
            status: DnsStatus::Ok,
            addresses: ips.into_iter().map(|ip| ip.to_string()).collect(),
        }
    } else if definitive {
        DnsAnswer::empty()
    } else {
        DnsAnswer::fail()
    }
}

pub fn default_resolvers() -> Vec<Arc<Resolver>> {
    let mut out = Vec::with_capacity(DOH_RESOLVERS.len() + 2);
    for &(host, path) in DOH_RESOLVERS {
        out.push(Arc::new(Resolver::new(
            format!("DoH {host}{path}"),
            ResolverBackend::Doh { host, path },
        )));
    }
    out.push(Arc::new(Resolver::new(
        "Яндекс DoT/853",
        ResolverBackend::Dot {
            servers: DOT_SERVERS,
            hostname: DOT_HOSTNAME,
        },
    )));
    out.push(Arc::new(Resolver::new(
        "Яндекс UDP/53",
        ResolverBackend::Udp {
            servers: UDP_RESOLVERS,
        },
    )));
    out
}

pub fn resolve_many(domains: &[String], workers: usize) -> Result<BTreeMap<String, DnsAnswer>> {
    let unique_names: Vec<String> = domains
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique_names.is_empty() {
        return Ok(BTreeMap::new());
    }

    let resolvers = default_resolvers();
    for resolver in &resolvers {
        if resolver.ask(PROBE_DOMAIN, 0).0 == DnsStatus::Fail {
            resolver.disable();
            eprintln!("ПРЕДУПРЕЖДЕНИЕ: {} недоступен, пропускаю", resolver.label);
        }
    }
    if !resolvers.iter().any(|r| r.is_enabled() && r.is_encrypted()) {
        return Err(AppError::Resolve(
            "ни один шифрованный DNS-резолвер не отвечает".to_string(),
        ));
    }

    let active: Vec<Arc<Resolver>> = resolvers.into_iter().filter(|r| r.is_enabled()).collect();

    let mut tasks = Vec::with_capacity(unique_names.len() * active.len());
    for (name_idx, _) in unique_names.iter().enumerate() {
        for res in &active {
            tasks.push((name_idx, Arc::clone(res)));
        }
    }

    let next_task = AtomicUsize::new(0);
    let partial: Mutex<Vec<Vec<DnsAnswer>>> =
        Mutex::new(vec![Vec::with_capacity(active.len()); unique_names.len()]);

    let worker_count = workers.max(1).min(tasks.len().max(1));
    thread::scope(|scope| {
        for _ in 0..worker_count {
            let tasks_ref = &tasks;
            let names_ref = &unique_names;
            let next_ref = &next_task;
            let partial_ref = &partial;
            scope.spawn(move || {
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some((name_idx, resolver)) = tasks_ref.get(idx) else {
                        break;
                    };
                    let ans = resolver.resolve(&names_ref[*name_idx]);
                    if let Ok(mut guard) = partial_ref.lock() {
                        guard[*name_idx].push(ans);
                    }
                }
            });
        }
    });

    let collected = partial.into_inner().unwrap_or_default();
    let mut out = BTreeMap::new();
    for (name, ans_list) in unique_names.into_iter().zip(collected) {
        out.insert(name, merge_answers(&ans_list));
    }
    Ok(out)
}
