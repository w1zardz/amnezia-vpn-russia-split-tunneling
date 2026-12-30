use std::cmp::Ordering;
use std::fmt;
use std::net::Ipv4Addr;

use crate::error::{AppError, Result};

pub const MIN_PREFIXLEN: u8 = 12;
pub const MAX_PREFIXLEN: u8 = 24;
pub const MAX_ADDRESSES: u64 = 40_000_000;

pub const PRIVATE_SUBNET_RANGES: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

pub const NON_ROUTABLE: [&str; 9] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const RESERVED_RANGES: [(u32, u8); 15] = [
    (0x0000_0000, 8),  // 0.0.0.0/8
    (0x0A00_0000, 8),  // 10.0.0.0/8
    (0x6440_0000, 10), // 100.64.0.0/10
    (0x7F00_0000, 8),  // 127.0.0.0/8
    (0xA9FE_0000, 16), // 169.254.0.0/16
    (0xAC10_0000, 12), // 172.16.0.0/12
    (0xC000_0000, 24), // 192.0.0.0/24
    (0xC000_0200, 24), // 192.0.2.0/24
    (0xC058_6300, 24), // 192.88.99.0/24
    (0xC0A8_0000, 16), // 192.168.0.0/16
    (0xC612_0000, 15), // 198.18.0.0/15
    (0xC633_6400, 24), // 198.51.100.0/24
    (0xCB00_7100, 24), // 203.0.113.0/24
    (0xE000_0000, 4),  // 224.0.0.0/4
    (0xF000_0000, 4),  // 240.0.0.0/4
];

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    pub network: u32,
    pub prefix: u8,
}

impl Ipv4Cidr {
    #[inline]
    pub const fn mask_for(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            (!0u32) << (32 - prefix)
        }
    }

    pub fn new(network: u32, prefix: u8) -> Result<Self> {
        if prefix > 32 {
            return Err(AppError::Catalog(format!(
                "некорректная длина префикса /{prefix}"
            )));
        }
        let mask = Self::mask_for(prefix);
        if (network & mask) != network {
            return Err(AppError::Catalog(format!(
                "CIDR {}/{} содержит ненулевые биты хоста",
                Ipv4Addr::from(network),
                prefix
            )));
        }
        Ok(Self { network, prefix })
    }

    #[inline]
    pub const fn new_loose(addr: u32, prefix: u8) -> Self {
        let mask = Self::mask_for(prefix);
        Self {
            network: addr & mask,
            prefix,
        }
    }

    #[inline]
    pub const fn from_host(addr: Ipv4Addr) -> Self {
        Self {
            network: u32::from_be_bytes(addr.octets()),
            prefix: 32,
        }
    }

    #[inline]
    pub const fn mask(self) -> u32 {
        Self::mask_for(self.prefix)
    }

    #[inline]
    pub const fn num_addresses(self) -> u64 {
        1u64 << (32 - self.prefix as u32)
    }

    #[inline]
    pub const fn start(self) -> u32 {
        self.network
    }

    #[inline]
    pub const fn end(self) -> u32 {
        if self.prefix == 0 {
            u32::MAX
        } else {
            self.network | (!Self::mask_for(self.prefix))
        }
    }

    #[inline]
    pub const fn contains_ip(self, ip: u32) -> bool {
        ip >= self.start() && ip <= self.end()
    }

    #[inline]
    pub const fn contains_addr(self, addr: Ipv4Addr) -> bool {
        self.contains_ip(u32::from_be_bytes(addr.octets()))
    }

    #[inline]
    pub const fn subnet_of(self, other: Self) -> bool {
        self.prefix >= other.prefix && self.start() >= other.start() && self.end() <= other.end()
    }

    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start() <= other.end() && other.start() <= self.end()
    }

    pub fn is_global(self) -> bool {
        let start = self.start();
        let end = self.end();
        for &(res_net, res_prefix) in &RESERVED_RANGES {
            let res = Self::new_loose(res_net, res_prefix);
            if start <= res.end() && res.start() <= end {
                return false;
            }
        }
        true
    }

    pub fn is_rfc1918(self) -> bool {
        const RFC1918: [(u32, u8); 3] = [
            (0x0A00_0000, 8),  // 10.0.0.0/8
            (0xAC10_0000, 12), // 172.16.0.0/12
            (0xC0A8_0000, 16), // 192.168.0.0/16
        ];
        RFC1918
            .iter()
            .any(|&(net, pfx)| self.subnet_of(Self::new_loose(net, pfx)))
    }

    pub fn parse_strict(value: &str) -> Result<Self> {
        let value = value.trim();
        if let Some((ip_part, pfx_part)) = value.split_once('/') {
            let addr = parse_canonical_ipv4(ip_part)?;
            if pfx_part.is_empty()
                || (pfx_part.len() > 1 && pfx_part.starts_with('0'))
                || !pfx_part.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(AppError::Catalog(format!("некорректный CIDR {value:?}")));
            }
            let prefix: u8 = pfx_part
                .parse()
                .map_err(|_| AppError::Catalog(format!("некорректный CIDR {value:?}")))?;
            Self::new(u32::from(addr), prefix)
                .map_err(|_| AppError::Catalog(format!("некорректный CIDR {value:?}")))
        } else {
            let addr = parse_canonical_ipv4(value)?;
            Ok(Self::from_host(addr))
        }
    }

    pub fn parse_loose(value: &str) -> Result<Self> {
        let value = value.trim();
        if let Some((ip_part, pfx_part)) = value.split_once('/') {
            let addr = parse_canonical_ipv4(ip_part)?;
            if pfx_part.is_empty() || !pfx_part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AppError::Catalog(format!("некорректный CIDR {value:?}")));
            }
            let prefix: u8 = pfx_part
                .parse()
                .map_err(|_| AppError::Catalog(format!("некорректный CIDR {value:?}")))?;
            if prefix > 32 {
                return Err(AppError::Catalog(format!("некорректный CIDR {value:?}")));
            }
            Ok(Self::new_loose(u32::from(addr), prefix))
        } else {
            let addr = parse_canonical_ipv4(value)?;
            Ok(Self::from_host(addr))
        }
    }

    /// Исключает подсеть `other` (которая должна быть `subnet_of(self)`), возвращая разбиение.
    pub fn address_exclude(self, other: Self) -> Vec<Self> {
        if !other.subnet_of(self) {
            if !self.overlaps(other) {
                return vec![self];
            }
            return Vec::new();
        }
        if self == other {
            return Vec::new();
        }
        let mut result = Vec::with_capacity((other.prefix - self.prefix) as usize);
        let mut current = self;
        while current.prefix < other.prefix {
            let next_prefix = current.prefix + 1;
            let step = 1u32 << (32 - next_prefix);
            let left = Self {
                network: current.network,
                prefix: next_prefix,
            };
            let right = Self {
                network: current.network + step,
                prefix: next_prefix,
            };
            if other.subnet_of(left) {
                result.push(right);
                current = left;
            } else {
                result.push(left);
                current = right;
            }
        }
        result.sort();
        result
    }
}

impl Ord for Ipv4Cidr {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.network, self.prefix).cmp(&(other.network, other.prefix))
    }
}

impl PartialOrd for Ipv4Cidr {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
}

impl fmt::Debug for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

pub fn parse_canonical_ipv4(value: &str) -> Result<Ipv4Addr> {
    if value.contains(':') {
        return Err(AppError::Catalog(format!(
            "поддерживается только IPv4, получено {value:?}"
        )));
    }
    let addr: Ipv4Addr = value
        .parse()
        .map_err(|_| AppError::Catalog(format!("некорректный IPv4 {value:?}")))?;
    if addr.to_string() != value {
        return Err(AppError::Catalog(format!("неканонический IPv4 {value:?}")));
    }
    Ok(addr)
}

pub fn is_global_ipv4(addr: Ipv4Addr) -> bool {
    Ipv4Cidr::from_host(addr).is_global()
}

pub fn parse_public_cidr(value: &str, where_label: &str) -> Result<Ipv4Cidr> {
    if value.contains(':') {
        return Err(AppError::Catalog(format!(
            "{where_label}: поддерживается только IPv4, получено {value:?}"
        )));
    }
    let net = Ipv4Cidr::parse_strict(value)
        .map_err(|_| AppError::Catalog(format!("{where_label}: некорректный CIDR {value:?}")))?;
    if net.prefix < MIN_PREFIXLEN {
        return Err(AppError::Catalog(format!(
            "{where_label}: сеть {value} слишком широкая"
        )));
    }
    if !net.is_global() {
        return Err(AppError::Catalog(format!(
            "{where_label}: сеть {value} не является публичной"
        )));
    }
    Ok(net)
}

/// Точный аналог `ipaddress.collapse_addresses` за O(N log N).
pub fn collapse_cidrs(networks: impl IntoIterator<Item = Ipv4Cidr>) -> Vec<Ipv4Cidr> {
    collapse_cidrs_bounded(networks, 0)
}

/// Схлопывает перекрывающиеся и соседние сети за O(N log N), не объединяя блоки шире `min_prefix`.
pub fn collapse_cidrs_bounded(
    networks: impl IntoIterator<Item = Ipv4Cidr>,
    min_prefix: u8,
) -> Vec<Ipv4Cidr> {
    let mut sorted: Vec<Ipv4Cidr> = networks.into_iter().collect();
    if sorted.is_empty() {
        return sorted;
    }
    sorted.sort_unstable();
    sorted.dedup();

    let mut stack: Vec<Ipv4Cidr> = Vec::with_capacity(sorted.len());
    for item in sorted {
        let mut current = Some(item);
        while let Some(cur) = current {
            let Some(&top) = stack.last() else {
                break;
            };
            // Если cur уже целиком покрыт top — отбрасываем cur.
            if cur.start() >= top.start() && cur.end() <= top.end() {
                current = None;
                break;
            }
            // Если top и cur соседние одинакового префикса и образуют выровненный супернет >= min_prefix.
            if top.prefix == cur.prefix && top.prefix > min_prefix {
                let top_count = top.num_addresses();
                if (top.start() as u64) + top_count == (cur.start() as u64) {
                    let parent_prefix = top.prefix - 1;
                    let parent_mask = Ipv4Cidr::mask_for(parent_prefix);
                    if (top.network & parent_mask) == top.network {
                        stack.pop();
                        current = Some(Ipv4Cidr {
                            network: top.network,
                            prefix: parent_prefix,
                        });
                        continue;
                    }
                }
            }
            break;
        }
        if let Some(cur) = current {
            stack.push(cur);
        }
    }
    stack
}

pub fn collapse_checked(networks: impl IntoIterator<Item = Ipv4Cidr>) -> Result<Vec<Ipv4Cidr>> {
    let collapsed = collapse_cidrs_bounded(networks, MIN_PREFIXLEN);
    let total: u64 = collapsed.iter().map(|n| n.num_addresses()).sum();
    if total > MAX_ADDRESSES {
        return Err(AppError::Catalog(format!(
            "суммарное покрытие {total} адресов превышает лимит {MAX_ADDRESSES}"
        )));
    }
    Ok(collapsed)
}

/// Вырезает `protected_ips` (`/32`) из набора direct-сетей, чтобы они всегда шли через VPN.
pub fn carve_protected_ips(
    networks: impl IntoIterator<Item = Ipv4Cidr>,
    protected_ips: &std::collections::BTreeSet<Ipv4Addr>,
) -> Vec<Ipv4Cidr> {
    let mut current: Vec<Ipv4Cidr> = networks.into_iter().collect();
    if protected_ips.is_empty() || current.is_empty() {
        return current;
    }
    for &ip in protected_ips {
        let target = Ipv4Cidr::from_host(ip);
        let mut next = Vec::with_capacity(current.len() + 8);
        for net in current {
            if net.contains_addr(ip) {
                next.extend(net.address_exclude(target));
            } else {
                next.push(net);
            }
        }
        current = next;
    }
    current
}

/// `0.0.0.0/0` минус заданные сети и `NON_ROUTABLE` — готовый список для WireGuard `AllowedIPs`.
pub fn invert_networks(cidrs: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    let mut exclude_input = Vec::with_capacity(cidrs.len() + NON_ROUTABLE.len());
    exclude_input.extend_from_slice(cidrs);
    for raw in NON_ROUTABLE {
        exclude_input.push(Ipv4Cidr::parse_strict(raw).expect("valid static NON_ROUTABLE"));
    }
    let exclude = collapse_cidrs(exclude_input);

    let mut remaining = vec![Ipv4Cidr {
        network: 0,
        prefix: 0,
    }];
    for net in exclude {
        let mut following = Vec::with_capacity(remaining.len() + 8);
        for current in remaining {
            if net.subnet_of(current) {
                following.extend(current.address_exclude(net));
            } else if !current.overlaps(net) {
                following.push(current);
            }
        }
        remaining = following;
    }
    collapse_cidrs(remaining)
}

/// Проверка покрытия за `O(log N)` по непересекающимся интервалам.
#[derive(Debug, Clone)]
pub struct NetworkIndex {
    ranges: Vec<(u32, u32)>,
}

impl NetworkIndex {
    pub fn new(networks: impl IntoIterator<Item = Ipv4Cidr>) -> Self {
        let collapsed = collapse_cidrs(networks);
        let ranges = collapsed
            .into_iter()
            .map(|n| (n.start(), n.end()))
            .collect();
        Self { ranges }
    }

    pub fn contains(&self, net: Ipv4Cidr) -> bool {
        let idx = self
            .ranges
            .partition_point(|&(start, _)| start <= net.start());
        if idx == 0 {
            return false;
        }
        net.end() <= self.ranges[idx - 1].1
    }

    pub fn len_collapsed(&self) -> usize {
        self.ranges.len()
    }
}
