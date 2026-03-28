use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub user: Option<String>,
    pub command: Option<String>,
}

impl std::fmt::Display for ProcessInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name, self.pid)
    }
}

impl std::hash::Hash for ProcessInfo {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.pid.hash(state);
    }
}

impl PartialEq for ProcessInfo {
    fn eq(&self, other: &Self) -> bool {
        self.pid == other.pid
    }
}

impl Eq for ProcessInfo {}

#[cfg(target_os = "macos")]
pub fn get_process_connections() -> std::collections::HashMap<u16, ProcessInfo> {
    use std::process::Command;

    let mut result = std::collections::HashMap::new();

    let output = match Command::new("lsof").args(["-i", "-n", "-P"]).output() {
        Ok(o) => o,
        Err(_) => return result,
    };

    let stdout = String::from_utf8_lossy(&output.stdout);

    for line in stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 9 {
            continue;
        }

        let name = parts[0].to_string();
        let pid: u32 = match parts[1].parse() {
            Ok(p) => p,
            Err(_) => continue,
        };

        let conn_str = parts[8];
        if let Some(port) = parse_lsof_port(conn_str) {
            let user = parts.get(2).map(|s| s.to_string());

            result.entry(port).or_insert(ProcessInfo {
                pid,
                name,
                path: None,
                user,
                command: None,
            });
        }
    }

    result
}

#[cfg(target_os = "linux")]
pub fn get_process_connections() -> std::collections::HashMap<u16, ProcessInfo> {
    let mut result = std::collections::HashMap::new();

    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let pid: u32 = match entry.file_name().to_string_lossy().parse() {
                Ok(p) => p,
                Err(_) => continue,
            };

            let tcp_path = entry.path().join("net/tcp");
            if let Ok(content) = std::fs::read_to_string(&tcp_path) {
                for line in content.lines().skip(1) {
                    if let Some(port) = parse_proc_net_port(line) {
                        let name = get_process_name(pid);
                        result.entry(port).or_insert(ProcessInfo {
                            pid,
                            name,
                            path: None,
                            user: None,
                            command: None,
                        });
                    }
                }
            }
        }
    }

    result
}

#[cfg(target_os = "windows")]
pub fn get_process_connections() -> std::collections::HashMap<u16, ProcessInfo> {
    std::collections::HashMap::new()
}

#[cfg(target_os = "macos")]
fn parse_lsof_port(s: &str) -> Option<u16> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        return None;
    }
    parts[1].parse().ok()
}

#[cfg(target_os = "linux")]
fn parse_proc_net_port(line: &str) -> Option<u16> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }

    let local = parts[1];
    let addr_parts: Vec<&str> = local.split(':').collect();
    if addr_parts.len() != 2 {
        return None;
    }

    u16::from_str_radix(addr_parts[1], 16).ok()
}

#[cfg(target_os = "linux")]
fn get_process_name(pid: u32) -> String {
    let path = format!("/proc/{}/comm", pid);
    std::fs::read_to_string(&path)
        .unwrap_or_default()
        .trim()
        .to_string()
}
