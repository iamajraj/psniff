use ratatui::{
    layout::{Constraint, Direction as LayoutDirection, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Tabs},
    Frame,
};
use std::collections::VecDeque;

use crate::models::{Connection, Packet};
use crate::stats::{format_bytes, format_rate, Stats};

const MAX_PACKETS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Packets,
    Connections,
    Processes,
    Stats,
}

impl Tab {
    pub fn titles() -> Vec<&'static str> {
        vec!["Packets", "Connections", "Processes", "Stats"]
    }

    pub fn next(self) -> Self {
        match self {
            Tab::Packets => Tab::Connections,
            Tab::Connections => Tab::Processes,
            Tab::Processes => Tab::Stats,
            Tab::Stats => Tab::Packets,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Tab::Packets => Tab::Stats,
            Tab::Connections => Tab::Packets,
            Tab::Processes => Tab::Connections,
            Tab::Stats => Tab::Processes,
        }
    }
}

pub struct App {
    pub tab: Tab,
    pub packets: VecDeque<Packet>,
    pub connections: Vec<Connection>,
    pub stats: Stats,
    pub selected: usize,
    pub scroll_offset: usize,
    pub filter: String,
    pub filter_active: bool,
    pub paused: bool,
    pub interface: String,
    pub help_visible: bool,
    pub copy_buffer: Option<String>,
}

impl App {
    pub fn new(interface: &str) -> Self {
        Self {
            tab: Tab::Packets,
            packets: VecDeque::with_capacity(MAX_PACKETS),
            connections: Vec::new(),
            stats: Stats {
                packets_total: 0,
                packets_in: 0,
                packets_out: 0,
                bytes_total: 0,
                bytes_in: 0,
                bytes_out: 0,
                start_time: std::time::Instant::now(),
                protocols: std::collections::HashMap::new(),
                top_talkers: Vec::new(),
                processes: std::collections::HashMap::new(),
                suspicious_ips: Vec::new(),
            },
            selected: 0,
            scroll_offset: 0,
            filter: String::new(),
            filter_active: false,
            paused: false,
            interface: interface.to_string(),
            help_visible: false,
            copy_buffer: None,
        }
    }

    pub fn add_packet(&mut self, packet: Packet) {
        if self.packets.len() >= MAX_PACKETS {
            self.packets.pop_front();
        }
        self.packets.push_back(packet);
    }

    pub fn update_connections(&mut self, connections: Vec<Connection>) {
        self.connections = connections;
    }

    pub fn update_stats(&mut self, stats: Stats) {
        self.stats = stats;
    }

    pub fn toggle_pause(&mut self) {
        self.paused = !self.paused;
    }

    pub fn toggle_filter(&mut self) {
        self.filter_active = !self.filter_active;
        if !self.filter_active {
            self.filter.clear();
            self.selected = 0;
        }
    }

    pub fn toggle_help(&mut self) {
        self.help_visible = !self.help_visible;
    }

    pub fn next_item(&mut self) {
        let len = match self.tab {
            Tab::Packets => self.filtered_packets().len(),
            Tab::Connections => self.connections.len(),
            Tab::Processes => self.stats.processes.len(),
            Tab::Stats => self.stats.top_talkers.len(),
        };
        if len > 0 {
            self.selected = (self.selected + 1) % len;
        }
    }

    pub fn prev_item(&mut self) {
        let len = match self.tab {
            Tab::Packets => self.filtered_packets().len(),
            Tab::Connections => self.connections.len(),
            Tab::Processes => self.stats.processes.len(),
            Tab::Stats => self.stats.top_talkers.len(),
        };
        if len > 0 {
            self.selected = if self.selected == 0 {
                len - 1
            } else {
                self.selected - 1
            };
        }
    }

    pub fn copy_selected(&mut self) {
        self.copy_buffer = match self.tab {
            Tab::Packets => {
                let packets = self.filtered_packets();
                packets.get(self.selected).map(|p| format_packet_copy(p))
            }
            Tab::Connections => self
                .connections
                .get(self.selected)
                .map(|c| format_connection_copy(c)),
            Tab::Processes => self
                .stats
                .processes
                .values()
                .collect::<Vec<_>>()
                .get(self.selected)
                .map(|p| format_process_copy(p)),
            Tab::Stats => None,
        };
    }

    fn filtered_packets(&self) -> Vec<&Packet> {
        let packets: Vec<&Packet> = self.packets.iter().rev().collect();

        if self.filter.is_empty() {
            return packets;
        }

        let filter = self.filter.to_lowercase();
        packets
            .into_iter()
            .filter(|p| {
                p.src_ip.to_string().contains(&filter)
                    || p.dst_ip.to_string().contains(&filter)
                    || p.protocol.as_str().to_lowercase().contains(&filter)
                    || p.process
                        .as_ref()
                        .map(|pr| pr.name.to_lowercase().contains(&filter))
                        .unwrap_or(false)
                    || p.hostname
                        .as_ref()
                        .map(|h| h.to_lowercase().contains(&filter))
                        .unwrap_or(false)
                    || p.src_port
                        .map(|pt| pt.to_string().contains(&filter))
                        .unwrap_or(false)
                    || p.dst_port
                        .map(|pt| pt.to_string().contains(&filter))
                        .unwrap_or(false)
            })
            .collect()
    }
}

fn format_packet_copy(p: &Packet) -> String {
    let src = match p.src_port {
        Some(port) => format!("{}:{}", p.src_ip, port),
        None => p.src_ip.to_string(),
    };
    let dst = match p.dst_port {
        Some(port) => format!("{}:{}", p.dst_ip, port),
        None => p.dst_ip.to_string(),
    };
    let process = p
        .process
        .as_ref()
        .map(|pr| pr.name.clone())
        .unwrap_or_default();
    let hostname = p.hostname.clone().unwrap_or_default();

    format!(
        "Time: {}\nDirection: {}\nProtocol: {}\nSource: {}\nDestination: {}\nHostname: {}\nSize: {}\nProcess: {}",
        p.timestamp.format("%Y-%m-%d %H:%M:%S.%3f"),
        p.direction.as_str(),
        p.protocol.as_str(),
        src,
        dst,
        hostname,
        format_bytes(p.size as u64),
        process
    )
}

fn format_connection_copy(c: &Connection) -> String {
    let src = format!("{}:{}", c.key.src_ip, c.key.src_port);
    let dst = format!("{}:{}", c.key.dst_ip, c.key.dst_port);
    let process = c
        .process
        .as_ref()
        .map(|p| p.name.clone())
        .unwrap_or_default();
    let hostname = c.hostname.clone().unwrap_or_default();

    format!(
        "Protocol: {}\nDirection: {}\nSource: {}\nDestination: {}\nHostname: {}\nProcess: {}\nTotal Bytes: {}\nPackets: {}\nDuration: {}s",
        c.key.protocol.as_str(),
        c.direction.as_str(),
        src,
        dst,
        hostname,
        process,
        format_bytes(c.total_bytes),
        c.total_packets,
        c.duration_secs()
    )
}

fn format_process_copy(p: &crate::stats::ProcessStats) -> String {
    format!(
        "PID: {}\nName: {}\nConnections: {}\nBytes In: {}\nBytes Out: {}\nTotal: {}",
        p.process.pid,
        p.process.name,
        p.connections,
        format_bytes(p.bytes_in),
        format_bytes(p.bytes_out),
        format_bytes(p.bytes_in + p.bytes_out)
    )
}

pub fn draw(f: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(f.area());

    draw_header(f, app, chunks[0]);

    match app.tab {
        Tab::Packets => draw_packets(f, app, chunks[1]),
        Tab::Connections => draw_connections(f, app, chunks[1]),
        Tab::Processes => draw_processes(f, app, chunks[1]),
        Tab::Stats => draw_stats(f, app, chunks[1]),
    }

    draw_status_bar(f, app, chunks[2]);

    if app.help_visible {
        draw_help(f);
    }

    if app.copy_buffer.is_some() {
        draw_copy_notification(f);
    }
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let titles: Vec<Line> = Tab::titles()
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if i == app.tab as usize {
                Line::styled(
                    *t,
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Line::styled(*t, Style::default().fg(Color::Gray))
            }
        })
        .collect();

    let paused_indicator = if app.paused { " [PAUSED]" } else { "" };

    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" psniff - {}{} ", app.interface, paused_indicator)),
        )
        .select(app.tab as usize)
        .highlight_style(Style::default().fg(Color::Yellow));

    f.render_widget(tabs, area);
}

fn draw_packets(f: &mut Frame, app: &App, area: Rect) {
    let packets = app.filtered_packets();
    let visible_rows = area.height.saturating_sub(2) as usize;

    let start = app
        .scroll_offset
        .min(packets.len().saturating_sub(visible_rows));

    let rows: Vec<Row> = packets
        .iter()
        .enumerate()
        .skip(start)
        .take(visible_rows)
        .map(|(idx, p)| {
            let is_selected = idx == app.selected;
            let style = if is_selected {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };

            let time = p.timestamp.format("%H:%M:%S.%3f");
            let src = format_addr(p.src_ip, p.src_port);
            let dst = format_addr(p.dst_ip, p.dst_port);
            let proto = p.protocol.as_str();
            let size = format_bytes(p.size as u64);
            let process = p.process.as_ref().map(|pr| pr.name.as_str()).unwrap_or("-");
            let hostname = p.hostname.as_deref().unwrap_or("-");

            Row::new(vec![
                Cell::from(time.to_string()).style(Style::default().fg(Color::Gray)),
                Cell::from(p.direction.as_str()).style(Style::default().fg(p.direction.color())),
                Cell::from(proto).style(Style::default().fg(p.protocol.color())),
                Cell::from(src),
                Cell::from(dst),
                Cell::from(hostname).style(Style::default().fg(Color::Blue)),
                Cell::from(size),
                Cell::from(process).style(Style::default().fg(Color::Cyan)),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Length(22),
            Constraint::Length(22),
            Constraint::Length(20),
            Constraint::Length(10),
            Constraint::Min(12),
        ],
    )
    .header(
        Row::new(vec![
            Cell::from("Time").style(Style::default().fg(Color::Yellow)),
            Cell::from("Dir").style(Style::default().fg(Color::Yellow)),
            Cell::from("Proto").style(Style::default().fg(Color::Yellow)),
            Cell::from("Source").style(Style::default().fg(Color::Yellow)),
            Cell::from("Dest").style(Style::default().fg(Color::Yellow)),
            Cell::from("Hostname").style(Style::default().fg(Color::Yellow)),
            Cell::from("Size").style(Style::default().fg(Color::Yellow)),
            Cell::from("Process").style(Style::default().fg(Color::Yellow)),
        ])
        .style(Style::default().bg(Color::Black)),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " Packets ({} shown, {} total) ",
        packets.len(),
        app.stats.packets_total
    )));

    f.render_widget(table, area);
}

fn draw_connections(f: &mut Frame, app: &App, area: Rect) {
    let visible_rows = area.height.saturating_sub(2) as usize;
    let start = app
        .scroll_offset
        .min(app.connections.len().saturating_sub(visible_rows));

    let rows: Vec<Row> = app
        .connections
        .iter()
        .enumerate()
        .skip(start)
        .take(visible_rows)
        .map(|(idx, c)| {
            let is_selected = idx == app.selected;
            let style = if is_selected {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };

            let src = format!("{}:{}", c.key.src_ip, c.key.src_port);
            let dst = format!("{}:{}", c.key.dst_ip, c.key.dst_port);
            let process = c.process.as_ref().map(|p| p.name.as_str()).unwrap_or("-");
            let hostname = c.hostname.as_deref().unwrap_or("-");

            Row::new(vec![
                Cell::from(c.key.protocol.as_str())
                    .style(Style::default().fg(c.key.protocol.color())),
                Cell::from(c.direction.as_str()).style(Style::default().fg(c.direction.color())),
                Cell::from(src),
                Cell::from(dst),
                Cell::from(hostname).style(Style::default().fg(Color::Blue)),
                Cell::from(format_bytes(c.total_bytes)),
                Cell::from(format_rate(c.bytes_per_second())),
                Cell::from(process).style(Style::default().fg(Color::Cyan)),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Length(22),
            Constraint::Length(22),
            Constraint::Length(25),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Min(12),
        ],
    )
    .header(Row::new(vec![
        Cell::from("Proto").style(Style::default().fg(Color::Yellow)),
        Cell::from("Dir").style(Style::default().fg(Color::Yellow)),
        Cell::from("Source").style(Style::default().fg(Color::Yellow)),
        Cell::from("Dest").style(Style::default().fg(Color::Yellow)),
        Cell::from("Hostname").style(Style::default().fg(Color::Yellow)),
        Cell::from("Bytes").style(Style::default().fg(Color::Yellow)),
        Cell::from("Rate").style(Style::default().fg(Color::Yellow)),
        Cell::from("Process").style(Style::default().fg(Color::Yellow)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Connections ({}) ", app.connections.len())),
    );

    f.render_widget(table, area);
}

fn draw_processes(f: &mut Frame, app: &App, area: Rect) {
    let mut processes: Vec<_> = app.stats.processes.values().collect();
    processes.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)));

    let visible_rows = area.height.saturating_sub(2) as usize;
    let start = app
        .scroll_offset
        .min(processes.len().saturating_sub(visible_rows));

    let rows: Vec<Row> = processes
        .iter()
        .enumerate()
        .skip(start)
        .take(visible_rows)
        .map(|(idx, p)| {
            let is_selected = idx == app.selected;
            let style = if is_selected {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };

            Row::new(vec![
                Cell::from(p.process.pid.to_string()),
                Cell::from(p.process.name.as_str()).style(Style::default().fg(Color::Cyan)),
                Cell::from(p.connections.to_string()),
                Cell::from(format_bytes(p.bytes_in + p.bytes_out)),
                Cell::from(format_bytes(p.bytes_in)).style(Style::default().fg(Color::LightBlue)),
                Cell::from(format_bytes(p.bytes_out)).style(Style::default().fg(Color::LightRed)),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Min(25),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(12),
        ],
    )
    .header(Row::new(vec![
        Cell::from("PID").style(Style::default().fg(Color::Yellow)),
        Cell::from("Process").style(Style::default().fg(Color::Yellow)),
        Cell::from("Conns").style(Style::default().fg(Color::Yellow)),
        Cell::from("Total").style(Style::default().fg(Color::Yellow)),
        Cell::from("In").style(Style::default().fg(Color::Yellow)),
        Cell::from("Out").style(Style::default().fg(Color::Yellow)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Processes ({}) ", processes.len())),
    );

    f.render_widget(table, area);
}

fn draw_stats(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Length(8), Constraint::Min(0)])
        .split(area);

    let elapsed = app.stats.start_time.elapsed();
    let uptime = format!(
        "{:02}:{:02}:{:02}",
        elapsed.as_secs() / 3600,
        (elapsed.as_secs() % 3600) / 60,
        elapsed.as_secs() % 60
    );

    let rate = crate::stats::StatsTracker::bytes_per_second_static(&app.stats);

    let stats_text = vec![
        Line::from(vec![
            Span::styled("Uptime: ", Style::default().fg(Color::Yellow)),
            Span::raw(uptime),
            Span::raw("  "),
            Span::styled("Total: ", Style::default().fg(Color::Yellow)),
            Span::raw(format_number(app.stats.packets_total)),
            Span::raw(" pkts / "),
            Span::raw(format_bytes(app.stats.bytes_total)),
        ]),
        Line::from(vec![
            Span::styled("Rate: ", Style::default().fg(Color::Yellow)),
            Span::styled(format_rate(rate), Style::default().fg(Color::Green)),
            Span::raw("  "),
            Span::styled("In: ", Style::default().fg(Color::Yellow)),
            Span::styled(
                format_bytes(app.stats.bytes_in),
                Style::default().fg(Color::LightBlue),
            ),
            Span::raw("  "),
            Span::styled("Out: ", Style::default().fg(Color::Yellow)),
            Span::styled(
                format_bytes(app.stats.bytes_out),
                Style::default().fg(Color::LightRed),
            ),
        ]),
        Line::from(vec![
            Span::styled("Packets: ", Style::default().fg(Color::Yellow)),
            Span::styled(
                format_number(app.stats.packets_in),
                Style::default().fg(Color::LightBlue),
            ),
            Span::raw(" in / "),
            Span::styled(
                format_number(app.stats.packets_out),
                Style::default().fg(Color::LightRed),
            ),
            Span::raw(" out"),
        ]),
    ];

    let stats_para =
        Paragraph::new(stats_text).block(Block::default().borders(Borders::ALL).title(" Summary "));

    f.render_widget(stats_para, chunks[0]);

    let mut protocols: Vec<_> = app.stats.protocols.values().collect();
    protocols.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let rows: Vec<Row> = protocols
        .iter()
        .map(|p| {
            Row::new(vec![
                Cell::from(p.name.as_str()),
                Cell::from(format_number(p.packets)),
                Cell::from(format_bytes(p.bytes)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(12),
            Constraint::Length(12),
        ],
    )
    .header(Row::new(vec![
        Cell::from("Protocol").style(Style::default().fg(Color::Yellow)),
        Cell::from("Packets").style(Style::default().fg(Color::Yellow)),
        Cell::from("Bytes").style(Style::default().fg(Color::Yellow)),
    ]))
    .block(Block::default().borders(Borders::ALL).title(" Protocols "));

    f.render_widget(table, chunks[1]);
}

fn draw_status_bar(f: &mut Frame, app: &App, area: Rect) {
    let status = if app.filter_active {
        Line::styled(
            format!(" Filter: {} [Enter: apply, Esc: cancel] ", app.filter),
            Style::default().fg(Color::Black).bg(Color::Yellow),
        )
    } else {
        let copy_msg = if app.copy_buffer.is_some() {
            " [Copied!]"
        } else {
            ""
        };
        Line::styled(
            format!(" Space: pause | Tab: switch | /: filter | y: copy | ?: help | r: reset | q: quit{}", copy_msg),
            Style::default().fg(Color::Gray).bg(Color::Black),
        )
    };

    f.render_widget(Paragraph::new(status), area);
}

fn draw_help(f: &mut Frame) {
    let area = centered_rect(50, 60, f.area());

    let help_text = vec![
        Line::styled(
            "psniff - Packet Sniffer",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Line::from(""),
        Line::styled("Navigation", Style::default().fg(Color::Cyan)),
        Line::from("  j/k, ↑/↓    Scroll up/down"),
        Line::from("  Tab         Next tab"),
        Line::from("  Shift+Tab   Previous tab"),
        Line::from(""),
        Line::styled("Actions", Style::default().fg(Color::Cyan)),
        Line::from("  Space       Pause/Resume capture"),
        Line::from("  /           Start filter"),
        Line::from("  Enter       Apply filter"),
        Line::from("  Esc         Cancel filter"),
        Line::from("  y           Copy selected item"),
        Line::from("  r           Reset statistics"),
        Line::from("  q           Quit"),
        Line::from(""),
        Line::styled("Press ? or Esc to close", Style::default().fg(Color::Gray)),
    ];

    let help =
        Paragraph::new(help_text).block(Block::default().borders(Borders::ALL).title(" Help "));

    f.render_widget(Clear, area);
    f.render_widget(help, area);
}

fn draw_copy_notification(f: &mut Frame) {
    let area = Rect::new(f.area().width / 2 - 10, f.area().height / 2, 20, 1);

    let notification = Paragraph::new(" Copied to clipboard! ")
        .style(Style::default().fg(Color::Black).bg(Color::Green));

    f.render_widget(notification, area);
}

fn format_addr(ip: std::net::IpAddr, port: Option<u16>) -> String {
    match port {
        Some(p) => format!("{}:{}", ip, p),
        None => ip.to_string(),
    }
}

fn format_number(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
