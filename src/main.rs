#![allow(dead_code)]

mod capture;
mod dns;
mod models;
mod stats;
mod ui;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::{Parser, Subcommand};
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use parking_lot::Mutex;
use ratatui::{backend::CrosstermBackend, Terminal};

use capture::{CaptureConfig, PacketCapture};
use dns::DnsResolver;
use models::ConnectionTracker;
use stats::StatsTracker;
use ui::App;

#[derive(Parser)]
#[command(name = "psniff")]
#[command(about = "A packet sniffer with TUI", version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[arg(short, long, help = "Network interface")]
    interface: Option<String>,

    #[arg(short, long, help = "BPF filter")]
    filter: Option<String>,

    #[arg(long, help = "Don't resolve hostnames")]
    no_dns: bool,
}

#[derive(Subcommand)]
enum Commands {
    Interfaces,
    Capture {
        #[arg(short, long)]
        interface: Option<String>,
        #[arg(short, long)]
        filter: Option<String>,
        #[arg(long)]
        no_dns: bool,
    },
    Quick {
        #[arg(short, long)]
        interface: Option<String>,
        #[arg(short, long)]
        filter: Option<String>,
        #[arg(short, long)]
        count: Option<usize>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Interfaces) => list_interfaces()?,
        Some(Commands::Capture {
            interface,
            filter,
            no_dns,
        }) => run_tui(interface, filter, !no_dns)?,
        Some(Commands::Quick {
            interface,
            filter,
            count,
        }) => run_quick_capture(interface, filter, count)?,
        None => run_tui(cli.interface, cli.filter, !cli.no_dns)?,
    }

    Ok(())
}

fn list_interfaces() -> Result<()> {
    let interfaces = PacketCapture::list_interfaces()?;

    println!("\nAvailable interfaces:\n");
    println!("{:<15} {:<30} {}", "Name", "Addresses", "Description");
    println!("{}", "-".repeat(70));

    for iface in interfaces {
        println!(
            "{:<15} {:<30} {}",
            iface.name,
            iface.addresses.join(", "),
            iface.description
        );
    }

    Ok(())
}

fn run_tui(interface: Option<String>, filter: Option<String>, resolve_dns: bool) -> Result<()> {
    let config = CaptureConfig {
        interface,
        filter,
        promiscuous: true,
        buffer_size: 10_000,
        snaplen: 65535,
    };

    let mut capture = PacketCapture::new(config)?;
    let interface_name = capture.device.name.clone();

    let running = Arc::new(AtomicBool::new(true));
    let paused = Arc::new(AtomicBool::new(false));
    let packets: Arc<Mutex<Vec<models::Packet>>> = Arc::new(Mutex::new(Vec::with_capacity(1000)));
    let stats = Arc::new(StatsTracker::new());
    let dns_resolver = if resolve_dns {
        Some(Arc::new(DnsResolver::new()))
    } else {
        None
    };
    let connections = Arc::new(Mutex::new(ConnectionTracker::new(1000)));

    let stats_clone = stats.clone();
    let packets_clone = packets.clone();
    let dns_clone = dns_resolver.clone();
    let connections_clone = connections.clone();
    let running_clone = running.clone();
    let paused_clone = paused.clone();

    capture.start(move |packet| {
        if !running_clone.load(Ordering::SeqCst) {
            return;
        }

        if !paused_clone.load(Ordering::SeqCst) {
            stats_clone.record_packet(
                packet.protocol,
                packet.direction,
                packet.size,
                packet.src_ip,
                packet.dst_ip,
                packet.src_port,
                packet.dst_port,
                packet.process.as_ref(),
            );

            if let Some(ref dns) = dns_clone {
                let ip = match packet.direction {
                    models::Direction::Outbound => packet.dst_ip,
                    models::Direction::Inbound => packet.src_ip,
                    models::Direction::Local => packet.dst_ip,
                };
                if let Some(hostname) = dns.resolve(ip) {
                    stats_clone.update_hostname(ip, hostname);
                }
            }

            connections_clone.lock().process_packet(&packet);

            let mut pkts = packets_clone.lock();
            if pkts.len() >= 500 {
                pkts.clear();
            }
            pkts.push(packet);
        }
    })?;

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(&interface_name);
    let mut last_copy_time: Option<Instant> = None;

    let res = run_app(
        &mut terminal,
        &mut app,
        &packets,
        &stats,
        &connections,
        &paused,
        &mut last_copy_time,
    );

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    capture.stop();
    running.store(false, Ordering::SeqCst);

    if let Err(e) = res {
        eprintln!("Error: {}", e);
    }

    Ok(())
}

fn run_app(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
    packets: &Arc<Mutex<Vec<models::Packet>>>,
    stats: &Arc<StatsTracker>,
    connections: &Arc<Mutex<ConnectionTracker>>,
    paused: &Arc<AtomicBool>,
    last_copy_time: &mut Option<Instant>,
) -> Result<()> {
    let mut last_update = Instant::now();
    let tick_rate = Duration::from_millis(50);

    loop {
        let now = Instant::now();

        if now.duration_since(last_update) >= Duration::from_millis(100) {
            if !app.paused {
                let mut pkts = packets.lock();
                for pkt in pkts.iter() {
                    app.add_packet(pkt.clone());
                }
                pkts.clear();
            }

            app.update_stats(stats.get_stats());
            app.update_connections(
                connections
                    .lock()
                    .get_connections()
                    .into_iter()
                    .cloned()
                    .collect(),
            );

            last_update = now;
        }

        if let Some(copy_time) = *last_copy_time {
            if now.duration_since(copy_time) > Duration::from_secs(2) {
                app.copy_buffer = None;
                *last_copy_time = None;
            }
        }

        terminal.draw(|f| ui::draw(f, app))?;

        if event::poll(tick_rate)? {
            if let Event::Key(key) = event::read()? {
                if app.filter_active {
                    match key.code {
                        KeyCode::Char(c) => app.filter.push(c),
                        KeyCode::Backspace => {
                            app.filter.pop();
                        }
                        KeyCode::Enter => app.filter_active = false,
                        KeyCode::Esc => {
                            app.filter.clear();
                            app.filter_active = false;
                        }
                        _ => {}
                    }
                } else if app.help_visible {
                    match key.code {
                        KeyCode::Char('?') | KeyCode::Esc => app.help_visible = false,
                        _ => {}
                    }
                } else {
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Char('c')
                            if key.modifiers.contains(KeyModifiers::CONTROL) =>
                        {
                            return Ok(());
                        }
                        KeyCode::Char('q') => return Ok(()),
                        KeyCode::Char(' ') => {
                            app.toggle_pause();
                            paused.store(app.paused, Ordering::SeqCst);
                        }
                        KeyCode::Tab => {
                            app.tab = app.tab.next();
                            app.selected = 0;
                            app.scroll_offset = 0;
                        }
                        KeyCode::BackTab => {
                            app.tab = app.tab.prev();
                            app.selected = 0;
                            app.scroll_offset = 0;
                        }
                        KeyCode::Char('j') | KeyCode::Down => app.next_item(),
                        KeyCode::Char('k') | KeyCode::Up => app.prev_item(),
                        KeyCode::Char('/') => app.toggle_filter(),
                        KeyCode::Char('?') => app.toggle_help(),
                        KeyCode::Char('y') => {
                            app.copy_selected();
                            if let Some(ref text) = app.copy_buffer {
                                copy_to_clipboard(text);
                                *last_copy_time = Some(now);
                            }
                        }
                        KeyCode::Char('r') => {
                            stats.reset();
                            packets.lock().clear();
                            app.packets.clear();
                            app.connections.clear();
                            app.selected = 0;
                            app.scroll_offset = 0;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn copy_to_clipboard(text: &str) {
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};
        let _ = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(text.as_bytes())?;
                }
                child.wait()?;
                Ok(())
            });
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::{Command, Stdio};
        let _ = Command::new("xclip")
            .args(["-selection", "clipboard"])
            .stdin(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(text.as_bytes())?;
                }
                child.wait()?;
                Ok(())
            });
    }
}

fn run_quick_capture(
    interface: Option<String>,
    filter: Option<String>,
    count: Option<usize>,
) -> Result<()> {
    let config = CaptureConfig {
        interface,
        filter,
        promiscuous: true,
        buffer_size: 10_000,
        snaplen: 65535,
    };

    let mut capture = PacketCapture::new(config)?;
    let running = Arc::new(AtomicBool::new(true));
    let packet_count = Arc::new(Mutex::new(0usize));
    let max_count = count.unwrap_or(0);

    let running_clone = running.clone();
    let count_clone = packet_count.clone();

    println!(
        "\n{:12} {:5} {:6} {:25} {:25} {:>10} {}",
        "TIME", "DIR", "PROTO", "SOURCE", "DEST", "SIZE", "PROCESS"
    );
    println!("{}", "-".repeat(95));

    capture.start(move |packet| {
        let time = packet.timestamp.format("%H:%M:%S.%3f");
        let dir = packet.direction.as_str();
        let proto = packet.protocol.as_str();
        let src = format_addr(packet.src_ip, packet.src_port);
        let dst = format_addr(packet.dst_ip, packet.dst_port);
        let size = stats::format_bytes(packet.size as u64);
        let process = packet
            .process
            .as_ref()
            .map(|p| p.name.as_str())
            .unwrap_or("-");

        println!(
            "{:12} {:5} {:6} {:25} {:25} {:>10} {}",
            time, dir, proto, src, dst, size, process
        );

        let mut cnt = count_clone.lock();
        *cnt += 1;
        if max_count > 0 && *cnt >= max_count {
            running_clone.store(false, Ordering::SeqCst);
        }
    })?;

    while running.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }

    capture.stop();
    Ok(())
}

fn format_addr(ip: std::net::IpAddr, port: Option<u16>) -> String {
    match port {
        Some(p) => format!("{}:{}", ip, p),
        None => ip.to_string(),
    }
}
