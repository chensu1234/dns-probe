# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] — 2026-05-13

### Added

- Initial release
- Raw DNS wire-format query engine via UDP
- Support for A, AAAA, MX, TXT, NS, CNAME, SOA, PTR, SRV, DNSKEY, DS, TLSA, CAA, NAPTR, ANY record types
- Delegation chain tracing (root → TLD → authoritative nameservers)
- Colorful terminal output with type-specific highlighting
- JSON output mode for scripting and pipeline integration
- Multiple query mode with min/avg/max timing statistics
- DNSSEC record support (DNSKEY parsing)
- Authority and additional section display
- Truncation flag (TC) and recursion available flag (RA) detection
- YAML configuration file support (config/dns-probe.yaml)
- Custom DNS server and port specification
- Configurable query timeout
- Comprehensive unit tests for core components