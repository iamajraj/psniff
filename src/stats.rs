use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::models::{Direction, ProcessInfo, Protocol};

#[derive(Debug, Clone)]
pub struct Stats {
    pub packets_total: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_total: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub start_time: Instant,
    pub protocols: HashMap<String, ProtocolStats>,
    pub top_talkers: Vec<TopTalker>,
    pub processes: HashMap<u32, ProcessStats>,
    pub suspicious_ips: Vec<SuspiciousActivity>,
}

#[derive(Debug, Clone)]
pub struct ProtocolStats {
    pub name: String,
    pub packets: u64,
    pub bytes: u64,
    pub connections: usize,
}

#[derive(Debug, Clone)]
pub struct TopTalker {
    pub ip: IpAddr,
    pub hostname: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
}

#[derive(Debug, Clone)]
pub struct ProcessStats {
    pub process: ProcessInfo,
    pub connections: usize,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
}

#[derive(Debug, Clone)]
pub struct SuspiciousActivity {
    pub ip: IpAddr,
    pub reason: String,
    pub severity: Severity,
    pub first_seen: Instant,
    pub last_seen: Instant,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

pub struct StatsTracker {
    stats: Arc<RwLock<StatsInner>>,
    thresholds: Thresholds,
}

struct StatsInner {
    start_time: Instant,
    packets_total: u64,
    packets_in: u64,
    packets_out: u64,
    bytes_total: u64,
    bytes_in: u64,
    bytes_out: u64,
    protocols: HashMap<String, ProtocolStats>,
    ip_stats: HashMap<IpAddr, IpStats>,
    process_stats: HashMap<u32, ProcessStatsInner>,
    recent_connections: Vec<(Instant, IpAddr, u16)>,
    suspicious: HashMap<IpAddr, SuspiciousActivity>,
    window_start: Instant,
    window_packets: u64,
    window_bytes: u64,
}

#[derive(Clone)]
struct IpStats {
    bytes_in: u64,
    bytes_out: u64,
    packets_in: u64,
    packets_out: u64,
    hostname: Option<String>,
}

#[derive(Clone)]
struct ProcessStatsInner {
    process: ProcessInfo,
    connections: usize,
    bytes_in: u64,
    bytes_out: u64,
    packets_in: u64,
    packets_out: u64,
}

struct Thresholds {
    max_pps: u64,
    max_bps: u64,
    max_connections_per_ip: usize,
    port_scan_threshold: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            max_pps: 100_000,
            max_bps: 1_000_000_000,
            max_connections_per_ip: 1000,
            port_scan_threshold: 20,
        }
    }
}

impl StatsTracker {
    pub fn new() -> Self {
        Self {
            stats: Arc::new(RwLock::new(StatsInner {
                start_time: Instant::now(),
                packets_total: 0,
                packets_in: 0,
                packets_out: 0,
                bytes_total: 0,
                bytes_in: 0,
                bytes_out: 0,
                protocols: HashMap::new(),
                ip_stats: HashMap::new(),
                process_stats: HashMap::new(),
                recent_connections: Vec::new(),
                suspicious: HashMap::new(),
                window_start: Instant::now(),
                window_packets: 0,
                window_bytes: 0,
            })),
            thresholds: Thresholds::default(),
        }
    }

    pub fn record_packet(
        &self,
        protocol: Protocol,
        direction: Direction,
        size: usize,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        _src_port: Option<u16>,
        dst_port: Option<u16>,
        process: Option<&ProcessInfo>,
    ) {
        let mut stats = self.stats.write();

        stats.packets_total += 1;
        stats.bytes_total += size as u64;

        match direction {
            Direction::Outbound => {
                stats.packets_out += 1;
                stats.bytes_out += size as u64;
            }
            Direction::Inbound => {
                stats.packets_in += 1;
                stats.bytes_in += size as u64;
            }
            Direction::Local => {}
        }

        let proto_name = protocol.as_str().to_string();
        let proto_stats = stats.protocols.entry(proto_name).or_insert(ProtocolStats {
            name: protocol.as_str().to_string(),
            packets: 0,
            bytes: 0,
            connections: 0,
        });
        proto_stats.packets += 1;
        proto_stats.bytes += size as u64;

        let remote_ip = match direction {
            Direction::Outbound => dst_ip,
            Direction::Inbound => src_ip,
            Direction::Local => dst_ip,
        };

        let ip_stats = stats.ip_stats.entry(remote_ip).or_insert(IpStats {
            bytes_in: 0,
            bytes_out: 0,
            packets_in: 0,
            packets_out: 0,
            hostname: None,
        });

        match direction {
            Direction::Outbound => {
                ip_stats.bytes_out += size as u64;
                ip_stats.packets_out += 1;
            }
            Direction::Inbound => {
                ip_stats.bytes_in += size as u64;
                ip_stats.packets_in += 1;
            }
            Direction::Local => {}
        }

        if let Some(proc) = process {
            let proc_stats = stats
                .process_stats
                .entry(proc.pid)
                .or_insert(ProcessStatsInner {
                    process: proc.clone(),
                    connections: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                    packets_in: 0,
                    packets_out: 0,
                });

            match direction {
                Direction::Outbound => {
                    proc_stats.bytes_out += size as u64;
                    proc_stats.packets_out += 1;
                }
                Direction::Inbound => {
                    proc_stats.bytes_in += size as u64;
                    proc_stats.packets_in += 1;
                }
                Direction::Local => {}
            }
        }

        if let Some(port) = dst_port {
            stats
                .recent_connections
                .push((Instant::now(), src_ip, port));
        }

        self.check_suspicious_activity(&mut stats, direction, size, src_ip, dst_port);
    }

    fn check_suspicious_activity(
        &self,
        stats: &mut StatsInner,
        direction: Direction,
        _size: usize,
        src_ip: IpAddr,
        dst_port: Option<u16>,
    ) {
        let now = Instant::now();
        let window = Duration::from_secs(1);

        if now.duration_since(stats.window_start) > window {
            let pps = stats.window_packets;
            let _bps = stats.window_bytes;

            if pps > self.thresholds.max_pps {
                let activity = stats
                    .suspicious
                    .entry(src_ip)
                    .or_insert(SuspiciousActivity {
                        ip: src_ip,
                        reason: format!("High PPS: {} packets/sec", pps),
                        severity: Severity::High,
                        first_seen: now,
                        last_seen: now,
                        count: 1,
                    });
                activity.last_seen = now;
                activity.count += 1;
            }

            stats.window_start = now;
            stats.window_packets = 0;
            stats.window_bytes = 0;
        }

        stats.window_packets += 1;
        stats.window_bytes += 0;

        if direction == Direction::Outbound {
            if let Some(port) = dst_port {
                let recent_count = stats
                    .recent_connections
                    .iter()
                    .filter(|(t, ip, p)| {
                        now.duration_since(*t) < Duration::from_secs(10)
                            && *ip == src_ip
                            && *p != port
                    })
                    .count();

                if recent_count > self.thresholds.port_scan_threshold {
                    let activity = stats
                        .suspicious
                        .entry(src_ip)
                        .or_insert(SuspiciousActivity {
                            ip: src_ip,
                            reason: "Possible port scan detected".to_string(),
                            severity: Severity::Medium,
                            first_seen: now,
                            last_seen: now,
                            count: 1,
                        });
                    activity.last_seen = now;
                    activity.count += 1;
                }
            }
        }

        stats
            .recent_connections
            .retain(|(t, _, _)| now.duration_since(*t) < Duration::from_secs(60));
    }

    pub fn update_hostname(&self, ip: IpAddr, hostname: String) {
        let mut stats = self.stats.write();
        if let Some(ip_stats) = stats.ip_stats.get_mut(&ip) {
            ip_stats.hostname = Some(hostname);
        }
    }

    pub fn get_stats(&self) -> Stats {
        let stats = self.stats.read();

        let mut top_talkers: Vec<TopTalker> = stats
            .ip_stats
            .iter()
            .map(|(ip, s)| TopTalker {
                ip: *ip,
                hostname: s.hostname.clone(),
                bytes_in: s.bytes_in,
                bytes_out: s.bytes_out,
                packets_in: s.packets_in,
                packets_out: s.packets_out,
            })
            .collect();

        top_talkers.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)));
        top_talkers.truncate(20);

        let processes: HashMap<u32, ProcessStats> = stats
            .process_stats
            .iter()
            .map(|(pid, s)| {
                (
                    *pid,
                    ProcessStats {
                        process: s.process.clone(),
                        connections: s.connections,
                        bytes_in: s.bytes_in,
                        bytes_out: s.bytes_out,
                        packets_in: s.packets_in,
                        packets_out: s.packets_out,
                    },
                )
            })
            .collect();

        Stats {
            packets_total: stats.packets_total,
            packets_in: stats.packets_in,
            packets_out: stats.packets_out,
            bytes_total: stats.bytes_total,
            bytes_in: stats.bytes_in,
            bytes_out: stats.bytes_out,
            start_time: stats.start_time,
            protocols: stats.protocols.clone(),
            top_talkers,
            processes,
            suspicious_ips: stats.suspicious.values().cloned().collect(),
        }
    }

    pub fn packets_per_second(&self) -> f64 {
        let stats = self.stats.read();
        let elapsed = stats.start_time.elapsed().as_secs_f64();
        if elapsed > 0.0 {
            stats.packets_total as f64 / elapsed
        } else {
            0.0
        }
    }

    pub fn bytes_per_second(&self) -> f64 {
        let stats = self.stats.read();
        let elapsed = stats.start_time.elapsed().as_secs_f64();
        if elapsed > 0.0 {
            stats.bytes_total as f64 / elapsed
        } else {
            0.0
        }
    }

    pub fn bytes_per_second_static(stats: &Stats) -> f64 {
        let elapsed = stats.start_time.elapsed().as_secs_f64();
        if elapsed > 0.0 {
            stats.bytes_total as f64 / elapsed
        } else {
            0.0
        }
    }

    pub fn reset(&self) {
        let mut stats = self.stats.write();
        *stats = StatsInner {
            start_time: Instant::now(),
            packets_total: 0,
            packets_in: 0,
            packets_out: 0,
            bytes_total: 0,
            bytes_in: 0,
            bytes_out: 0,
            protocols: HashMap::new(),
            ip_stats: HashMap::new(),
            process_stats: HashMap::new(),
            recent_connections: Vec::new(),
            suspicious: HashMap::new(),
            window_start: Instant::now(),
            window_packets: 0,
            window_bytes: 0,
        };
    }
}

impl Default for StatsTracker {
    fn default() -> Self {
        Self::new()
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    if bytes_per_sec >= GB {
        format!("{:.2} GB/s", bytes_per_sec / GB)
    } else if bytes_per_sec >= MB {
        format!("{:.2} MB/s", bytes_per_sec / MB)
    } else if bytes_per_sec >= KB {
        format!("{:.2} KB/s", bytes_per_sec / KB)
    } else {
        format!("{:.0} B/s", bytes_per_sec)
    }
}
