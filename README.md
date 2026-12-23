# Nipto.                                  # NIPTO — Network Inspection & Probing Tool

A fast, zero-dependency TCP, HTTP, and SSL/TLS scanner written in Elixir. NIPTO grabs service banners, inspects X.509 SSL/TLS certificates, checks certificate expiration, and audits missing HTTP security headers.

## Features
- **Fast Concurrent Scanning:** Supports single hosts, comma-separated targets, port ranges (`1-1024`), and IPv4 CIDR subnets (`192.168.1.0/24`).
- **SSL/TLS & Certificate Inspection:** Extracts Common Name (CN), Subject Alternative Names (SANs), negotiated protocol/cipher, certificate validity dates, and alerts on expired or soon-to-expire certs.
- **Security Auditing:** Flags weak TLS protocols (`TLSv1.0` / `TLSv1.1`) and checks for missing HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`).
- **Flexible Output:** View results in a clean terminal table or export directly to structured JSON.

## Requirements
- Elixir 1.14+ (Erlang/OTP) — no external Mix dependencies required.

## Usage

```bash
# Basic HTTP/TLS scan with verbose security header audit
elixir nipto.exs --host example.com --ports 80,443,8443 -v

# Scan a local CIDR subnet and save results to JSON
elixir nipto.exs --host 192.168.1.0/24 --ports 22,80,443 -c 100 --out scan.json

# View all options
elixir nipto.exs --help.                                                          
Disclaimer

This tool is intended for educational purposes, network administration, and authorized security auditing only. Do not scan networks or systems without explicit permission.
