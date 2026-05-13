# DNS Probe

> 🧪 Advanced DNS lookup and diagnostic tool — query any record type, trace delegation chains, and get structured output.

[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Build](https://img.shields.io/badge/Build-Passing-brightgreen.svg)]()

**dns-probe** is a fast, dependency-free DNS diagnostic tool written in Node.js. It speaks DNS at the wire format level — giving you full access to TTLs, authority records, DNSSEC data, and truncation flags — while presenting results in a clean, colorful terminal UI.

---

## ✨ Features

- 🔍 **All standard record types** — A, AAAA, MX, TXT, NS, CNAME, SOA, PTR, SRV, DNSKEY, DS, TLSA, CAA, NAPTR, ANY
- 📡 **Raw wire-format queries** — parses real DNS packet structure (headers, flags, authority, additional sections)
- 🏃 **Trace mode** — walks the full DNS delegation chain (root → TLD → authoritative)
- 🎨 **Colorful terminal output** — type-specific highlighting for IPs, mail servers, and record data
- 📊 **JSON output** — machine-readable results for scripting and pipeline integration
- ⚡ **Concurrent queries** — probe multiple domains or multiple times with timing stats
- 🛡️ **DNSSEC support** — request and display DNSKEY records
- 🔧 **Custom DNS servers** — query any resolver (Google, Cloudflare, Quad9, self-hosted)
- ⚙️ **YAML configuration** — file-based config as fallback for CLI options
- 📈 **Verbose timing** — min/avg/max latency across multiple queries

---

## 🏃 Quick Start

### Installation

```bash
# Clone the repo
git clone https://github.com/chensu1234/dns-probe.git
cd dns-probe

# Install (zero runtime deps)
npm install

# Run directly
node bin/dns-probe example.com

# Or install globally
npm link
dns-probe example.com
```

### Usage

```bash
# Basic A record lookup
dns-probe example.com

# MX records with verbose timing
dns-probe -t MX -v example.com

# Query specific DNS server (Cloudflare)
dns-probe -s 1.1.1.1 -t AAAA example.com

# Trace delegation path
dns-probe --trace example.com

# JSON output for scripting
dns-probe -j example.com | jq .

# Multiple domains, multiple queries
dns-probe -c 3 example.com github.com
```

---

## ⚙️ Configuration

Create `config/dns-probe.yaml` (or `~/.config/dns-probe.yaml`) to set defaults:

```yaml
# Default DNS server
server: 8.8.8.8

# Default query port
port: 53

# Default query timeout (ms)
timeout: 5000

# Default record type
type: A

# Number of queries per domain
count: 1

# Enable verbose output by default
verbose: false

# Output format: text | json
format: text
```

CLI arguments always override config file values.

---

## 📋 Command Line Options

| Short | Long | Default | Description |
|-------|------|---------|-------------|
| `-t` | `--type <type>` | `A` | DNS record type |
| `-s` | `--server <ip>` | `8.8.8.8` | DNS server IP address |
| `-p` | `--port <port>` | `53` | DNS server port |
| `-T` | `--timeout <ms>` | `5000` | Query timeout in ms |
| `-c` | `--count <n>` | `1` | Number of queries to send |
| `-v` | `--verbose` | `false` | Verbose output with timing |
| `-j` | `--json` | `false` | Output as JSON |
| `-x` | `--trace` | `false` | Trace DNS delegation path |
| `-e` | `--edns` | `false` | Enable EDNS client subnet |
| `-d` | `--dnssec` | `false` | Request DNSSEC records |
| | `--short` | `false` | Short output (answers only) |
| `-h` | `--help` | | Show help |

### Supported Record Types

`A` `AAAA` `MX` `TXT` `NS` `CNAME` `SOA` `PTR` `SRV` `DNSKEY` `DS` `TLSA` `CAA` `NAPTR` `ANY`

---

## 📁 Project Structure

```
dns-probe/
├── README.md              # This file
├── LICENSE                # MIT License
├── CHANGELOG.md           # Version history
├── package.json           # Project manifest
├── bin/
│   └── dns-probe          # CLI entry point (executable)
├── src/
│   ├── index.js           # Core orchestrator
│   ├── dns-client.js      # DNS wire-format query engine
│   ├── output.js          # Terminal output formatter
│   ├── trace.js           # Delegation chain tracer
│   └── config.js          # YAML config loader
├── config/
│   └── dns-probe.yaml     # Default configuration
└── tests/
    ├── dns-client.test.js  # DNS client unit tests
    ├── output.test.js      # Output formatting tests
    └── integration.test.js # End-to-end integration tests
```

---

## 📝 CHANGELOG

### [1.0.0] — 2026-05-13

**Initial release**

- Raw DNS wire-format query engine (UDP)
- Support for 15+ DNS record types
- Delegation chain tracing (dig +trace style)
- Colorful terminal output with type-specific highlighting
- JSON output mode for scripting
- DNSSEC record support (DNSKEY)
- Authority and additional section display
- YAML configuration file support
- Truncation and recursion flag detection
- Multiple query mode with timing statistics

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">

Built with Node.js · DNS wire protocol · MIT License

</div>