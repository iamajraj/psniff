use super::ProcessInfo;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Packet {
    pub timestamp: DateTime<Utc>,
    pub interface: String,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Protocol,
    pub size: usize,
    pub direction: Direction,
    pub process: Option<ProcessInfo>,
    pub hostname: Option<String>,
    pub flags: Vec<TcpFlag>,
    pub payload_preview: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    TCP,
    UDP,
    ICMP,
    IGMP,
    DNS,
    HTTP,
    HTTPS,
    SSH,
    FTP,
    SMTP,
    Other(u8),
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::TCP => "TCP",
            Protocol::UDP => "UDP",
            Protocol::ICMP => "ICMP",
            Protocol::IGMP => "IGMP",
            Protocol::DNS => "DNS",
            Protocol::HTTP => "HTTP",
            Protocol::HTTPS => "HTTPS",
            Protocol::SSH => "SSH",
            Protocol::FTP => "FTP",
            Protocol::SMTP => "SMTP",
            Protocol::Other(_n) => "OTHER",
        }
    }

    pub fn color(&self) -> ratatui::style::Color {
        use ratatui::style::Color;
        match self {
            Protocol::TCP => Color::Cyan,
            Protocol::UDP => Color::Yellow,
            Protocol::ICMP => Color::Red,
            Protocol::DNS => Color::Magenta,
            Protocol::HTTP => Color::Green,
            Protocol::HTTPS => Color::LightGreen,
            _ => Color::Gray,
        }
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    Outbound,
    Inbound,
    Local,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Outbound => "OUT",
            Direction::Inbound => "IN",
            Direction::Local => "LOCAL",
        }
    }

    pub fn color(&self) -> ratatui::style::Color {
        use ratatui::style::Color;
        match self {
            Direction::Outbound => Color::LightRed,
            Direction::Inbound => Color::LightBlue,
            Direction::Local => Color::Gray,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpFlag {
    SYN,
    ACK,
    FIN,
    RST,
    PSH,
    URG,
    SYNACK,
}

impl TcpFlag {
    pub fn as_str(&self) -> &'static str {
        match self {
            TcpFlag::SYN => "SYN",
            TcpFlag::ACK => "ACK",
            TcpFlag::FIN => "FIN",
            TcpFlag::RST => "RST",
            TcpFlag::PSH => "PSH",
            TcpFlag::URG => "URG",
            TcpFlag::SYNACK => "SYN-ACK",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PacketBuilder {
    pub timestamp: Option<DateTime<Utc>>,
    pub interface: Option<String>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Option<Protocol>,
    pub size: Option<usize>,
    pub direction: Option<Direction>,
    pub process: Option<ProcessInfo>,
    pub hostname: Option<String>,
    pub flags: Vec<TcpFlag>,
    pub payload_preview: Option<String>,
}

impl PacketBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn timestamp(mut self, ts: DateTime<Utc>) -> Self {
        self.timestamp = Some(ts);
        self
    }

    pub fn interface(mut self, iface: String) -> Self {
        self.interface = Some(iface);
        self
    }

    pub fn src_ip(mut self, ip: IpAddr) -> Self {
        self.src_ip = Some(ip);
        self
    }

    pub fn dst_ip(mut self, ip: IpAddr) -> Self {
        self.dst_ip = Some(ip);
        self
    }

    pub fn src_port(mut self, port: u16) -> Self {
        self.src_port = Some(port);
        self
    }

    pub fn dst_port(mut self, port: u16) -> Self {
        self.dst_port = Some(port);
        self
    }

    pub fn protocol(mut self, proto: Protocol) -> Self {
        self.protocol = Some(proto);
        self
    }

    pub fn size(mut self, sz: usize) -> Self {
        self.size = Some(sz);
        self
    }

    pub fn direction(mut self, dir: Direction) -> Self {
        self.direction = Some(dir);
        self
    }

    pub fn process(mut self, proc_info: ProcessInfo) -> Self {
        self.process = Some(proc_info);
        self
    }

    pub fn hostname(mut self, host: String) -> Self {
        self.hostname = Some(host);
        self
    }

    pub fn flags(mut self, flags: Vec<TcpFlag>) -> Self {
        self.flags = flags;
        self
    }

    pub fn payload(mut self, preview: String) -> Self {
        self.payload_preview = Some(preview);
        self
    }

    pub fn build(self) -> Result<Packet, &'static str> {
        Ok(Packet {
            timestamp: self.timestamp.unwrap_or_else(Utc::now),
            interface: self.interface.ok_or("interface missing")?,
            src_ip: self.src_ip.ok_or("src_ip missing")?,
            dst_ip: self.dst_ip.ok_or("dst_ip missing")?,
            src_port: self.src_port,
            dst_port: self.dst_port,
            protocol: self.protocol.ok_or("protocol missing")?,
            size: self.size.ok_or("size missing")?,
            direction: self.direction.ok_or("direction missing")?,
            process: self.process,
            hostname: self.hostname,
            flags: self.flags,
            payload_preview: self.payload_preview,
        })
    }
}

pub fn parse_ip(data: &[u8], is_ipv6: bool) -> Option<IpAddr> {
    if is_ipv6 {
        if data.len() >= 16 {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&data[..16]);
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        } else {
            None
        }
    } else {
        if data.len() >= 4 {
            Some(IpAddr::V4(Ipv4Addr::new(
                data[0], data[1], data[2], data[3],
            )))
        } else {
            None
        }
    }
}

pub fn get_protocol_name(port: u16) -> Option<&'static str> {
    match port {
        20 | 21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        25 | 587 | 465 => Some("SMTP"),
        53 => Some("DNS"),
        67 | 68 => Some("DHCP"),
        80 => Some("HTTP"),
        110 => Some("POP3"),
        143 => Some("IMAP"),
        443 => Some("HTTPS"),
        993 => Some("IMAPS"),
        995 => Some("POP3S"),
        3306 => Some("MySQL"),
        5432 => Some("PostgreSQL"),
        6379 => Some("Redis"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}
