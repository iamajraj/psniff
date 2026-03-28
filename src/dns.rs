use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct DnsResolver {
    cache: Arc<RwLock<DnsCache>>,
    pending: Arc<RwLock<HashMap<IpAddr, Instant>>>,
}

struct DnsCache {
    entries: HashMap<IpAddr, DnsEntry>,
    max_entries: usize,
    ttl: Duration,
}

struct DnsEntry {
    hostname: Option<String>,
    resolved_at: Instant,
}

impl DnsResolver {
    pub fn new() -> Self {
        Self {
            cache: Arc::new(RwLock::new(DnsCache {
                entries: HashMap::new(),
                max_entries: 10_000,
                ttl: Duration::from_secs(300),
            })),
            pending: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn resolve(&self, ip: IpAddr) -> Option<String> {
        {
            let cache = self.cache.read();
            if let Some(entry) = cache.entries.get(&ip) {
                if entry.resolved_at.elapsed() < cache.ttl {
                    return entry.hostname.clone();
                }
            }
        }

        {
            let pending = self.pending.read();
            if let Some(&last_attempt) = pending.get(&ip) {
                if last_attempt.elapsed() < Duration::from_secs(5) {
                    return None;
                }
            }
        }

        self.resolve_async(ip);
        None
    }

    fn resolve_async(&self, ip: IpAddr) {
        let cache = self.cache.clone();
        let pending = self.pending.clone();

        pending.write().insert(ip, Instant::now());

        std::thread::spawn(move || {
            let hostname = lookup_ip(ip);

            {
                let mut cache = cache.write();
                if cache.entries.len() >= cache.max_entries {
                    cache.prune();
                }
                cache.entries.insert(
                    ip,
                    DnsEntry {
                        hostname,
                        resolved_at: Instant::now(),
                    },
                );
            }

            pending.write().remove(&ip);
        });
    }

    pub fn resolve_sync(&self, ip: IpAddr) -> Option<String> {
        {
            let cache = self.cache.read();
            if let Some(entry) = cache.entries.get(&ip) {
                if entry.resolved_at.elapsed() < cache.ttl {
                    return entry.hostname.clone();
                }
            }
        }

        let hostname = lookup_ip(ip);

        {
            let mut cache = self.cache.write();
            if cache.entries.len() >= cache.max_entries {
                cache.prune();
            }
            cache.entries.insert(
                ip,
                DnsEntry {
                    hostname: hostname.clone(),
                    resolved_at: Instant::now(),
                },
            );
        }

        hostname
    }

    pub fn get_cached(&self, ip: &IpAddr) -> Option<String> {
        let cache = self.cache.read();
        cache.entries.get(ip).and_then(|e| e.hostname.clone())
    }

    pub fn cache_size(&self) -> usize {
        self.cache.read().entries.len()
    }
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsCache {
    fn prune(&mut self) {
        let now = Instant::now();
        let old_entries: Vec<IpAddr> = self
            .entries
            .iter()
            .filter(|(_, e)| now.duration_since(e.resolved_at) > self.ttl)
            .map(|(ip, _)| *ip)
            .take(self.entries.len() / 4)
            .collect();

        for ip in old_entries {
            self.entries.remove(&ip);
        }
    }
}

fn lookup_ip(ip: IpAddr) -> Option<String> {
    dns_lookup::lookup_addr(&ip).ok()
}

pub fn resolve_hostname(ip: IpAddr) -> Option<String> {
    dns_lookup::lookup_addr(&ip).ok()
}
