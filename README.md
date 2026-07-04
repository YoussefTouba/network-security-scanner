# Network Security Scanner 🔒

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

A powerful CLI tool for checking HTTP security headers, SSL/TLS certificates, open ports, and DNS information — all from your terminal.

Built with **zero external dependencies** (uses only Python stdlib).

---

## Features

| Feature | Description |
|---------|-------------|
| **📋 HTTP Security Headers** | Checks 8 critical headers: HSTS, X-Frame-Options, CSP, X-Content-Type-Options, X-XSS-Protection, Referrer-Policy, Permissions-Policy, Cache-Control |
| **🔐 SSL/TLS Check** | Validates certificates: expiry, issuer, SANs, days remaining |
| **🚪 Port Scan** | Scans 19 common ports (HTTP, SSH, MySQL, Redis, etc.) |
| **🌐 DNS Info** | Resolves IPv4, IPv6, and FQDN |
| **📄 Multiple Output Formats** | Console (human-readable), JSON, CSV, HTML report |
| **📂 Batch Scan** | Scan multiple URLs from a file |
| **🐍 Zero Dependencies** | Only Python standard library — no pip install required |

---

## Installation

```bash
# Clone the repo
git clone https://github.com/YoussefTouba/network-security-scanner.git
cd network-security-scanner

# Make it executable (optional)
chmod +x security_scanner.py
```

That's it. No `pip install`. No virtualenv. No requirements.txt.

---

## Usage

### Quick scan (single URL)

```bash
python3 security_scanner.py yousseftouba.com
```

### Full scan (SSL + ports + DNS)

```bash
python3 security_scanner.py example.com --ssl --ports --dns
```

### Verbose mode (shows header values)

```bash
python3 security_scanner.py example.com --ssl --verbose
```

### Batch scan (from file)

```bash
python3 security_scanner.py -f urls.txt --ssl --ports --dns
```

### Export as JSON

```bash
python3 security_scanner.py example.com --ssl --json
```

### Export as CSV

```bash
python3 security_scanner.py example.com --csv -o results.csv
```

### Generate HTML report

```bash
python3 security_scanner.py example.com --ssl --ports --html
```

### Save output to file

```bash
python3 security_scanner.py example.com --json -o scan_result.json
```

---

## Options

| Flag | Description |
|------|-------------|
| `urls` | Target URL(s) to scan (space-separated, defaults to yousseftouba.com) |
| `-f, --file` | Scan URLs from a text file (one per line, `#` for comments) |
| `--ssl` | Check SSL/TLS certificate |
| `--ports` | Scan common open ports |
| `--dns` | Show DNS information |
| `-v, --verbose` | Show detailed output (header values, extra info) |
| `--json` | Output results as JSON |
| `--csv` | Output results as CSV |
| `--html` | Generate standalone HTML report |
| `-o, --output` | Save output to file |

---

## Example output

```
============================================================
NETWORK SECURITY SCANNER
============================================================
  Target  : https://example.com
  Host    : example.com
  HTTP    : 200
  Time    : 2026-07-04T11:30:40.258969+00:00
============================================================

📋 HTTP SECURITY HEADERS
------------------------------------------------------------
  ✓ Present     Strict-Transport-Security     Forces HTTPS (HSTS)
  ✓ Present     X-Frame-Options               Clickjacking protection
  ✓ Present     X-Content-Type-Options        MIME-sniffing protection
  ✗ Missing     Content-Security-Policy       CSP header
  ... 

🔐 SSL/TLS CERTIFICATE
------------------------------------------------------------
  ✓ Valid certificate
  Subject : example.com
  Issuer  : Let's Encrypt
  Expires : Sep 15 2026 (73 days left)
  
🚪 PORT SCAN (common ports)
------------------------------------------------------------
  Open ports:
       80  HTTP
      443  HTTPS

🌐 DNS INFO
------------------------------------------------------------
  IPv4 : 93.184.216.34
```

---

## Project structure

```
network-security-scanner/
├── security_scanner.py   # Main scanner script
└── README.md             # This file
```

---

## Security

This tool performs **passive** and **non-intrusive** checks:
- **Headers**: Reads HTTP response headers only (no payload)
- **SSL**: Uses standard Python SSL handshake
- **Ports**: TCP connection attempts (SYN only, no data sent)
- **DNS**: Standard DNS resolution

⚠️ Only scan websites you own or have permission to test.

---

## License

MIT — do what you want with it.

---

## Author

**Youssef Touba** — Digital Consultant  
🌐 [yousseftouba.com](https://yousseftouba.com)  
🐙 [GitHub](https://github.com/YoussefTouba)