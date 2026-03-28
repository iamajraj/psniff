use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

use super::{Direction, Packet, ProcessInfo, Protocol};

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ConnectionKey {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub protocol: Protocol,
}

impl Hash for ConnectionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.src_ip.hash(state);
        self.src_port.hash(state);
        self.dst_ip.hash(state);
        self.dst_port.hash(state);
        self.protocol.as_str().hash(state);
    }
}

#[derive(Debug, Clone)]
pub struct Connection {
    pub key: ConnectionKey,
    pub process: Option<ProcessInfo>,
    pub hostname: Option<String>,
    pub direction: Direction,
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub packets_out: u64,
    pub packets_in: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub is_suspicious: bool,
    pub suspicion_reasons: Vec<String>,
}

impl Connection {
    pub fn from_packet(packet: &Packet) -> Option<Self> {
        let src_port = packet.src_port?;
        let dst_port = packet.dst_port?;

        Some(Self {
            key: ConnectionKey {
                src_ip: packet.src_ip,
                src_port,
                dst_ip: packet.dst_ip,
                dst_port,
                protocol: packet.protocol,
            },
            process: packet.process.clone(),
            hostname: packet.hostname.clone(),
            direction: packet.direction,
            first_seen: packet.timestamp,
            last_seen: packet.timestamp,
            total_packets: 1,
            total_bytes: packet.size as u64,
            packets_out: if packet.direction == Direction::Outbound {
                1
            } else {
                0
            },
            packets_in: if packet.direction == Direction::Inbound {
                1
            } else {
                0
            },
            bytes_out: if packet.direction == Direction::Outbound {
                packet.size as u64
            } else {
                0
            },
            bytes_in: if packet.direction == Direction::Inbound {
                packet.size as u64
            } else {
                0
            },
            is_suspicious: false,
            suspicion_reasons: Vec::new(),
        })
    }

    pub fn update(&mut self, packet: &Packet) {
        self.last_seen = packet.timestamp;
        self.total_packets += 1;
        self.total_bytes += packet.size as u64;

        match packet.direction {
            Direction::Outbound => {
                self.packets_out += 1;
                self.bytes_out += packet.size as u64;
            }
            Direction::Inbound => {
                self.packets_in += 1;
                self.bytes_in += packet.size as u64;
            }
            Direction::Local => {}
        }
    }

    pub fn duration_secs(&self) -> i64 {
        (self.last_seen - self.first_seen).num_seconds()
    }

    pub fn bytes_per_second(&self) -> f64 {
        let secs = self.duration_secs().max(1);
        self.total_bytes as f64 / secs as f64
    }

    pub fn packets_per_second(&self) -> f64 {
        let secs = self.duration_secs().max(1);
        self.total_packets as f64 / secs as f64
    }
}

pub struct ConnectionTracker {
    connections: HashMap<ConnectionKey, Connection>,
    max_connections: usize,
}

impl ConnectionTracker {
    pub fn new(max_connections: usize) -> Self {
        Self {
            connections: HashMap::new(),
            max_connections,
        }
    }

    pub fn process_packet(&mut self, packet: &Packet) {
        if let Some(conn) = Connection::from_packet(packet) {
            let key = conn.key.clone();

            if let Some(existing) = self.connections.get_mut(&key) {
                existing.update(packet);
            } else {
                if self.connections.len() >= self.max_connections {
                    self.prune_old_connections();
                }
                self.connections.insert(key, conn);
            }
        }
    }

    fn prune_old_connections(&mut self) {
        let keys_to_remove: Vec<ConnectionKey> = self
            .connections
            .iter()
            .filter_map(|(k, v)| {
                let age = (chrono::Utc::now() - v.last_seen).num_seconds();
                if age > 60 {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .take(self.connections.len() / 4)
            .collect();

        for key in keys_to_remove {
            self.connections.remove(&key);
        }
    }

    pub fn get_connections(&self) -> Vec<&Connection> {
        let mut conns: Vec<_> = self.connections.values().collect();
        conns.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        conns
    }

    pub fn get_by_process(&self, pid: u32) -> Vec<&Connection> {
        self.connections
            .values()
            .filter(|c| c.process.as_ref().map(|p| p.pid == pid).unwrap_or(false))
            .collect()
    }

    pub fn count(&self) -> usize {
        self.connections.len()
    }
}
