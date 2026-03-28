use anyhow::{Context, Result};
use parking_lot::RwLock;
use pcap::{Capture, Device, Packet as PcapPacket};
use std::net::IpAddr;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::models::{Direction, Packet, PacketBuilder, ProcessInfo, Protocol, TcpFlag};

pub struct CaptureConfig {
    pub interface: Option<String>,
    pub filter: Option<String>,
    pub promiscuous: bool,
    pub buffer_size: usize,
    pub snaplen: i32,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            interface: None,
            filter: None,
            promiscuous: true,
            buffer_size: 10_000,
            snaplen: 65535,
        }
    }
}

pub struct PacketCapture {
    pub device: Device,
    config: CaptureConfig,
    running: Arc<RwLock<bool>>,
    local_ips: Vec<IpAddr>,
}

impl PacketCapture {
    pub fn new(config: CaptureConfig) -> Result<Self> {
        let device = if let Some(ref iface) = config.interface {
            Device::list()?
                .into_iter()
                .find(|d| &d.name == iface)
                .with_context(|| format!("Interface '{}' not found", iface))?
        } else {
            Device::lookup()
                .context("No default device found")
                .and_then(|opt| opt.context("No default device available"))?
        };

        let local_ips = get_local_ips();

        Ok(Self {
            device,
            config,
            running: Arc::new(RwLock::new(false)),
            local_ips,
        })
    }

    pub fn list_interfaces() -> Result<Vec<InterfaceInfo>> {
        let devices = Device::list()?;
        Ok(devices
            .into_iter()
            .map(|d| InterfaceInfo {
                name: d.name,
                description: d.desc.unwrap_or_default(),
                addresses: d
                    .addresses
                    .into_iter()
                    .map(|a| a.addr.to_string())
                    .collect(),
            })
            .collect())
    }

    pub fn start<F>(&mut self, mut callback: F) -> Result<()>
    where
        F: FnMut(Packet) + Send + 'static,
    {
        let mut cap = Capture::from_device(self.device.clone())?
            .promisc(self.config.promiscuous)
            .snaplen(self.config.snaplen)
            .buffer_size(self.config.buffer_size as i32)
            .open()?;

        if let Some(ref filter) = self.config.filter {
            cap.filter(filter, true)?;
        }

        *self.running.write() = true;
        let running = self.running.clone();
        let local_ips = self.local_ips.clone();
        let interface_name = self.device.name.clone();

        thread::spawn(move || {
            let mut last_process_refresh = Instant::now();
            let mut process_cache: Option<std::collections::HashMap<u16, ProcessInfo>> = None;

            while *running.read() {
                match cap.next_packet() {
                    Ok(raw_packet) => {
                        if let Some(packet) = parse_packet(
                            &raw_packet,
                            &interface_name,
                            &local_ips,
                            &mut process_cache,
                            &mut last_process_refresh,
                        ) {
                            callback(packet);
                        }
                    }
                    Err(e) => {
                        tracing::debug!("Packet capture error: {}", e);
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
        });

        Ok(())
    }

    pub fn stop(&self) {
        *self.running.write() = false;
    }

    pub fn is_running(&self) -> bool {
        *self.running.read()
    }
}

#[derive(Debug, Clone)]
pub struct InterfaceInfo {
    pub name: String,
    pub description: String,
    pub addresses: Vec<String>,
}

fn get_local_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();

    #[cfg(target_os = "macos")]
    {
        if let Ok(addrs) = nix::ifaddrs::getifaddrs() {
            for addr in addrs {
                if let Some(sockaddr) = addr.address {
                    if let Some(ip) = sockaddr.as_sockaddr_in() {
                        ips.push(IpAddr::V4(ip.ip().into()));
                    } else if let Some(ip) = sockaddr.as_sockaddr_in6() {
                        ips.push(IpAddr::V6(ip.ip()));
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::fs;
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let addr_path = entry.path().join("address");
                if let Ok(mac) = fs::read_to_string(&addr_path) {
                    if !mac.trim().starts_with("00:00:00") {
                        if let Ok(addrs) = local_ip_address::list_afinet_netifas() {
                            for (name, ip) in addrs {
                                if name == entry.file_name().to_string_lossy() {
                                    ips.push(ip);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(addrs) = local_ip_address::list_afinet_netifas() {
            for (_, ip) in addrs {
                ips.push(ip);
            }
        }
    }

    ips
}

fn parse_packet(
    raw: &PcapPacket<'_>,
    interface: &str,
    local_ips: &[IpAddr],
    process_cache: &mut Option<std::collections::HashMap<u16, ProcessInfo>>,
    last_refresh: &mut Instant,
) -> Option<Packet> {
    let data = raw.data;
    let size = data.len();

    if data.len() < 14 {
        return None;
    }

    let ethertype = u16::from_be_bytes([data[12], data[13]]);
    let (ip_data, _is_ipv6) = match ethertype {
        0x0800 => (&data[14..], false),
        0x86DD => (&data[14..], true),
        _ => return None,
    };

    if ip_data.is_empty() {
        return None;
    }

    let (src_ip, dst_ip, protocol, src_port, dst_port, flags, payload_offset) =
        parse_headers(ip_data)?;

    let direction = determine_direction(&src_ip, &dst_ip, local_ips);

    let process = if direction == Direction::Outbound {
        if process_cache.is_none() || last_refresh.elapsed() > Duration::from_secs(5) {
            *process_cache = Some(get_process_connections_cached());
            *last_refresh = Instant::now();
        }

        src_port.and_then(|port| {
            process_cache
                .as_ref()
                .and_then(|cache| cache.get(&port).cloned())
        })
    } else {
        None
    };

    let payload_preview = extract_payload_preview(ip_data, payload_offset);

    let protocol = determine_protocol(protocol, src_port, dst_port);

    let mut builder = PacketBuilder::new()
        .timestamp(
            chrono::DateTime::from_timestamp(
                raw.header.ts.tv_sec as i64,
                raw.header.ts.tv_usec as u32 * 1000,
            )
            .unwrap_or_else(chrono::Utc::now),
        )
        .interface(interface.to_string())
        .src_ip(src_ip)
        .dst_ip(dst_ip)
        .protocol(protocol)
        .size(size)
        .direction(direction)
        .flags(flags);

    if let Some(port) = src_port {
        builder = builder.src_port(port);
    }
    if let Some(port) = dst_port {
        builder = builder.dst_port(port);
    }
    if let Some(proc) = process {
        builder = builder.process(proc);
    }
    if let Some(payload) = payload_preview {
        builder = builder.payload(payload);
    }

    builder.build().ok()
}

fn parse_headers(
    data: &[u8],
) -> Option<(
    IpAddr,
    IpAddr,
    u8,
    Option<u16>,
    Option<u16>,
    Vec<TcpFlag>,
    usize,
)> {
    let version = data[0] >> 4;

    if version == 4 {
        parse_ipv4_headers(data)
    } else if version == 6 {
        parse_ipv6_headers(data)
    } else {
        None
    }
}

fn parse_ipv4_headers(
    data: &[u8],
) -> Option<(
    IpAddr,
    IpAddr,
    u8,
    Option<u16>,
    Option<u16>,
    Vec<TcpFlag>,
    usize,
)> {
    if data.len() < 20 {
        return None;
    }

    use std::net::Ipv4Addr;

    let ihl = (data[0] & 0x0F) as usize * 4;
    if data.len() < ihl {
        return None;
    }

    let src_ip = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    let protocol = data[9];

    let (src_port, dst_port, flags, payload_offset) = parse_transport(data, ihl, protocol)?;

    Some((
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        flags,
        payload_offset,
    ))
}

fn parse_ipv6_headers(
    data: &[u8],
) -> Option<(
    IpAddr,
    IpAddr,
    u8,
    Option<u16>,
    Option<u16>,
    Vec<TcpFlag>,
    usize,
)> {
    if data.len() < 40 {
        return None;
    }

    use std::net::Ipv6Addr;

    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[8..24]);
    dst_bytes.copy_from_slice(&data[24..40]);

    let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));
    let protocol = data[6];

    let (src_port, dst_port, flags, payload_offset) = parse_transport(data, 40, protocol)?;

    Some((
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        flags,
        payload_offset,
    ))
}

fn parse_transport(
    data: &[u8],
    offset: usize,
    protocol: u8,
) -> Option<(Option<u16>, Option<u16>, Vec<TcpFlag>, usize)> {
    match protocol {
        6 => parse_tcp(data, offset),
        17 => parse_udp(data, offset),
        1 => Some((None, None, vec![], offset + 8)),
        _ => Some((None, None, vec![], offset)),
    }
}

fn parse_tcp(
    data: &[u8],
    offset: usize,
) -> Option<(Option<u16>, Option<u16>, Vec<TcpFlag>, usize)> {
    if data.len() < offset + 20 {
        return None;
    }

    let tcp_data = &data[offset..];
    let src_port = u16::from_be_bytes([tcp_data[0], tcp_data[1]]);
    let dst_port = u16::from_be_bytes([tcp_data[2], tcp_data[3]]);

    let tcp_header_len = ((tcp_data[12] >> 4) as usize) * 4;
    let flags_byte = tcp_data[13];

    let mut flags = Vec::new();
    if flags_byte & 0x02 != 0 && flags_byte & 0x10 != 0 {
        flags.push(TcpFlag::SYNACK);
    } else if flags_byte & 0x02 != 0 {
        flags.push(TcpFlag::SYN);
    }
    if flags_byte & 0x10 != 0 && !flags.contains(&TcpFlag::SYNACK) {
        flags.push(TcpFlag::ACK);
    }
    if flags_byte & 0x01 != 0 {
        flags.push(TcpFlag::FIN);
    }
    if flags_byte & 0x04 != 0 {
        flags.push(TcpFlag::RST);
    }
    if flags_byte & 0x08 != 0 {
        flags.push(TcpFlag::PSH);
    }
    if flags_byte & 0x20 != 0 {
        flags.push(TcpFlag::URG);
    }

    Some((
        Some(src_port),
        Some(dst_port),
        flags,
        offset + tcp_header_len,
    ))
}

fn parse_udp(
    data: &[u8],
    offset: usize,
) -> Option<(Option<u16>, Option<u16>, Vec<TcpFlag>, usize)> {
    if data.len() < offset + 8 {
        return None;
    }

    let udp_data = &data[offset..];
    let src_port = u16::from_be_bytes([udp_data[0], udp_data[1]]);
    let dst_port = u16::from_be_bytes([udp_data[2], udp_data[3]]);

    Some((Some(src_port), Some(dst_port), vec![], offset + 8))
}

fn determine_direction(src_ip: &IpAddr, dst_ip: &IpAddr, local_ips: &[IpAddr]) -> Direction {
    let src_is_local = local_ips.contains(src_ip) || is_loopback(src_ip);
    let dst_is_local = local_ips.contains(dst_ip) || is_loopback(dst_ip);

    match (src_is_local, dst_is_local) {
        (true, true) => Direction::Local,
        (true, false) => Direction::Outbound,
        (false, true) => Direction::Inbound,
        (false, false) => Direction::Local,
    }
}

fn is_loopback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn determine_protocol(ip_protocol: u8, src_port: Option<u16>, dst_port: Option<u16>) -> Protocol {
    let port = src_port.or(dst_port);

    match port {
        Some(53) => Protocol::DNS,
        Some(80) => Protocol::HTTP,
        Some(443) => Protocol::HTTPS,
        Some(22) => Protocol::SSH,
        Some(21) | Some(20) => Protocol::FTP,
        Some(25) | Some(587) | Some(465) => Protocol::SMTP,
        _ => match ip_protocol {
            6 => Protocol::TCP,
            17 => Protocol::UDP,
            1 => Protocol::ICMP,
            2 => Protocol::IGMP,
            n => Protocol::Other(n),
        },
    }
}

fn extract_payload_preview(data: &[u8], offset: usize) -> Option<String> {
    if offset >= data.len() {
        return None;
    }

    let payload = &data[offset..];
    let preview_len = payload.len().min(64);

    let preview: String = payload[..preview_len]
        .iter()
        .filter(|b| **b >= 32 && **b < 127)
        .map(|b| *b as char)
        .collect();

    if preview.len() > 3 {
        Some(preview)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
use crate::models::get_process_connections as get_process_connections_cached;

#[cfg(target_os = "linux")]
use crate::models::get_process_connections as get_process_connections_cached;

#[cfg(target_os = "windows")]
fn get_process_connections_cached() -> std::collections::HashMap<u16, ProcessInfo> {
    std::collections::HashMap::new()
}
