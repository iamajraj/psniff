# psniff

A packet sniffer with TUI for macOS and Linux.

## Features

- Real-time packet capture with TUI interface
- Protocol detection (TCP, UDP, ICMP, DNS, HTTP, HTTPS, SSH, FTP, SMTP)
- Process mapping (see which process owns a connection)
- Connection tracking with statistics
- DNS hostname resolution
- BPF filter support
- Copy packet/connection info to clipboard

## Requirements

- Root privileges (sudo) for packet capture
- macOS or Linux

## Usage

```bash
# List interfaces
sudo psniff interfaces

# Capture on default interface
sudo psniff

# Capture on specific interface
sudo psniff -i en0

# With BPF filter
sudo psniff -i en0 -f "tcp port 80"

# Quick capture to stdout (10 packets)
sudo psniff quick -i en0 -c 10

# Skip DNS resolution
sudo psniff --no-dns
```

## Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `Space` | Pause/Resume capture |
| `Tab` | Next tab |
| `Shift+Tab` | Previous tab |
| `j` / `↓` | Scroll down |
| `k` / `↑` | Scroll up |
| `/` | Start filter |
| `Enter` | Apply filter |
| `Esc` | Cancel filter |
| `y` | Copy selected item |
| `r` | Reset statistics |
| `?` | Show help |
| `q` | Quit |

## Tabs

1. **Packets** - Live packet stream with timestamps, direction, protocol, addresses, hostnames, and processes
2. **Connections** - Active connections with bandwidth stats
3. **Processes** - Per-process network usage
4. **Stats** - Overall statistics and protocol distribution

## Build

```bash
cargo build --release
```

The binary will be at `target/release/psniff`.

## Author
Muhammad Raj | [@iamajraj](https://github.com/iamajraj)

## License
MIT