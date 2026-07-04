#!/usr/bin/env python3
"""
Network Security Scanner — Advanced Edition
Checks HTTP security headers, SSL/TLS certificates, open ports, and DNS info.

Author: Youssef Touba
GitHub: https://github.com/YoussefTouba/network-security-scanner
"""

import argparse
import csv
import html
import io
import json
import os
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Security headers to check
# ---------------------------------------------------------------------------
HEADERS_TO_CHECK = {
    "Strict-Transport-Security": "Forces HTTPS connections (HSTS)",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "MIME-sniffing protection",
    "Content-Security-Policy": "Controls resource loading (CSP)",
    "X-XSS-Protection": "Legacy XSS filter",
    "Referrer-Policy": "Controls referrer header leakage",
    "Permissions-Policy": "Controls browser API access",
    "Cache-Control": "Controls caching behaviour",
}

# Common ports for the quick port scan
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SMTP (submission)",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

COLOR_GREEN = "\033[92m"
COLOR_YELLOW = "\033[93m"
COLOR_RED = "\033[91m"
COLOR_CYAN = "\033[96m"
COLOR_RESET = "\033[0m"
COLOR_BOLD = "\033[1m"


def color(text, code):
    """Wrap text in a terminal colour code (no-op if not a tty)."""
    if not sys.stdout.isatty():
        return text
    return f"{code}{text}{COLOR_RESET}"


def green(text):
    return color(text, COLOR_GREEN)


def yellow(text):
    return color(text, COLOR_YELLOW)


def red(text):
    return color(text, COLOR_RED)


def cyan(text):
    return color(text, COLOR_CYAN)


def bold(text):
    return color(text, COLOR_BOLD)


# ---------------------------------------------------------------------------
# 1. HTTP Security Headers Scan
# ---------------------------------------------------------------------------

def fetch_headers(url: str, timeout: int = 10):
    """Fetch HTTP response headers for a URL."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    req = urllib.request.Request(url, headers={"User-Agent": "SecurityScanner/2.0"})
    response = urllib.request.urlopen(req, timeout=timeout)
    return url, response.status, dict(response.headers)


def check_headers(headers: dict, verbose: bool = False):
    """Check which security headers are present and return a results dict."""
    results = {}
    for header, description in HEADERS_TO_CHECK.items():
        value = headers.get(header)
        if value is not None:
            results[header] = {"status": "present", "value": value, "description": description}
        else:
            results[header] = {"status": "missing", "value": None, "description": description}
    return results


# ---------------------------------------------------------------------------
# 2. SSL/TLS Certificate Check
# ---------------------------------------------------------------------------

def check_ssl(hostname: str, port: int = 443, timeout: int = 10):
    """Check SSL/TLS certificate for a hostname."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"valid": False, "error": "No certificate returned"}
                # Parse expiry
                not_after_str = cert.get("notAfter", "")
                not_before_str = cert.get("notBefore", "")
                expiry_info = {}
                if not_after_str:
                    # Format: 'Jul  4 23:59:59 2026 GMT'
                    expiry = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                    expiry_info["expires"] = not_after_str
                    expiry_info["expired"] = expiry.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc)
                    days_left = (expiry.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
                    expiry_info["days_left"] = days_left
                if not_before_str:
                    expiry_info["issued"] = not_before_str

                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))

                return {
                    "valid": True,
                    "subject": subject.get("commonName", hostname),
                    "organization": subject.get("organizationName", "N/A"),
                    "issuer": issuer.get("organizationName", "Unknown"),
                    "issuer_cn": issuer.get("commonName", "Unknown"),
                    "serial": cert.get("serialNumber", "N/A"),
                    **expiry_info,
                    "san": cert.get("subjectAltName", []),
                    "version": cert.get("version", "N/A"),
                }
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": f"Certificate verification failed: {e}"}
    except ssl.SSLError as e:
        return {"valid": False, "error": f"SSL error: {e}"}
    except socket.timeout:
        return {"valid": False, "error": "Connection timed out"}
    except socket.gaierror:
        return {"valid": False, "error": "Could not resolve hostname"}
    except ConnectionRefusedError:
        return {"valid": False, "error": "Connection refused"}
    except Exception as e:
        return {"valid": False, "error": str(e)}


# ---------------------------------------------------------------------------
# 3. Port Scan
# ---------------------------------------------------------------------------

def scan_ports(hostname: str, timeout: float = 1.5):
    """Try to connect to common ports and report which are open."""
    results = {}
    for port, service in COMMON_PORTS.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((hostname, port))
            sock.close()
            results[port] = {"service": service, "open": result == 0}
        except Exception:
            results[port] = {"service": service, "open": None}
        # Tiny delay to be polite
        time.sleep(0.05)
    return results


# ---------------------------------------------------------------------------
# 4. DNS Info
# ---------------------------------------------------------------------------

def dns_info(hostname: str):
    """Gather basic DNS information for a hostname."""
    info = {}
    try:
        info["ipv4"] = socket.gethostbyname(hostname)
    except socket.gaierror:
        info["ipv4"] = None

    try:
        addrs = socket.getaddrinfo(hostname, None)
        ipv6s = list(set(a[4][0] for a in addrs if a[0] == socket.AF_INET6))
        info["ipv6"] = ipv6s if ipv6s else None
    except Exception:
        info["ipv6"] = None

    try:
        info["hostname"] = socket.getfqdn(hostname)
    except Exception:
        info["hostname"] = None

    return info


# ---------------------------------------------------------------------------
# 5. Full scan on one URL
# ---------------------------------------------------------------------------

def scan_single(url: str, opts: argparse.Namespace):
    """Run all requested scans on a single target."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    hostname = urllib.parse.urlparse(url).hostname
    if not hostname:
        return {
            "url": url,
            "hostname": None,
            "scan_time": datetime.now(timezone.utc).isoformat(),
            "error": f"Could not extract hostname from URL: {url}",
        }
    result = {
        "url": url,
        "hostname": hostname,
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "headers": None,
        "ssl": None,
        "ports": None,
        "dns": None,
        "error": None,
    }

    # --- HTTP Headers ---
    try:
        resolved_url, status_code, headers_dict = fetch_headers(url)
        result["status_code"] = status_code
        result["resolved_url"] = resolved_url
        result["headers"] = check_headers(headers_dict, verbose=opts.verbose)
    except Exception as e:
        result["error"] = f"HTTP scan failed: {e}"

    # --- SSL Check ---
    if opts.ssl:
        if hostname:
            try:
                result["ssl"] = check_ssl(hostname)
            except Exception as e:
                result["ssl"] = {"valid": False, "error": str(e)}

    # --- Port Scan ---
    if opts.ports and hostname:
        try:
            result["ports"] = scan_ports(hostname)
        except Exception as e:
            result["ports"] = {"error": str(e)}

    # --- DNS Info ---
    if opts.dns and hostname:
        try:
            result["dns"] = dns_info(hostname)
        except Exception as e:
            result["dns"] = {"error": str(e)}

    return result


# ---------------------------------------------------------------------------
# Output formatters
# ---------------------------------------------------------------------------

def print_console(result: dict, verbose: bool):
    """Pretty-print results to the terminal."""
    r = result  # short alias

    # Banner
    print(f"\n{cyan('=' * 60)}")
    print(f"{bold('NETWORK SECURITY SCANNER')}")
    print(f"{cyan('=' * 60)}")
    print(f"  Target  : {r['url']}")
    print(f"  Host    : {r.get('hostname', '?')}")
    if r.get("status_code"):
        print(f"  HTTP    : {r['status_code']}")
    print(f"  Time    : {r['scan_time']}")
    print(f"{cyan('=' * 60)}")

    # --- Error ---
    if r.get("error"):
        print(f"\n{red('✖ ERROR:')} {r['error']}")

    # --- HTTP Headers ---
    if r.get("headers"):
        print(f"\n{bold('📋 HTTP SECURITY HEADERS')}")
        print("-" * 60)
        headers = r["headers"]
        found = sum(1 for h in headers.values() if h["status"] == "present")
        for hdr, info in headers.items():
            status = green("✓ Present") if info["status"] == "present" else red("✗ Missing")
            val = f" → {info['value']}" if info["value"] and verbose else ""
            print(f"  {status:12s}  {hdr:30s}  {info['description']}{val}")
        print(f"\n  Score: {green(str(found))} / {len(headers)}")
        if found == len(headers):
            print(f"  {green('🟢 Excellent — all security headers present')}")
        elif found >= len(headers) // 2:
            print(f"  {yellow('🟡 Good — consider adding the missing headers')}")
        else:
            print(f"  {red('🔴 Needs improvement — several security headers missing')}")

    # --- SSL ---
    if r.get("ssl"):
        ssl_info = r["ssl"]
        print(f"\n{bold('🔐 SSL/TLS CERTIFICATE')}")
        print("-" * 60)
        if ssl_info.get("valid"):
            print(f"  {green('✓ Valid certificate')}")
            print(f"  Subject : {ssl_info.get('subject', '?')}")
            print(f"  Org     : {ssl_info.get('organization', '?')}")
            print(f"  Issuer  : {ssl_info.get('issuer', '?')}")
            print(f"  Issued  : {ssl_info.get('issued', '?')}")
            print(f"  Expires : {ssl_info.get('expires', '?')}")
            days = ssl_info.get("days_left")
            if days is not None:
                if days < 0:
                    print(f"  Status  : {red(f'✗ Expired {abs(days)} days ago')}")
                elif days < 30:
                    print(f"  Status  : {yellow(f'⚠ Expires in {days} days — renew soon')}")
                else:
                    print(f"  Status  : {green(f'✓ Valid for {days} more days')}")
            if ssl_info.get("san"):
                print(f"  SANs    : {len(ssl_info['san'])} alt names")
        else:
            print(f"  {red('✖ ' + ssl_info.get('error', 'Unknown error'))}")

    # --- Ports ---
    if r.get("ports"):
        print(f"\n{bold('🚪 PORT SCAN (common ports)')}")
        print("-" * 60)
        open_ports = {p: d for p, d in r["ports"].items() if d.get("open")}
        closed_ports = {p: d for p, d in r["ports"].items() if d.get("open") is False}
        if open_ports:
            print(f"  {yellow('Open ports:')}")
            for port in sorted(open_ports.keys()):
                print(f"    {green(f'{port:>5}')}  {open_ports[port]['service']}")
        else:
            print(f"  {green('✓ No common ports open (all filtered/closed)')}")
        total = len(r["ports"])
        open_count = len(open_ports)
        print(f"  Score: {open_count}/{total} ports open")

    # --- DNS ---
    if r.get("dns"):
        print(f"\n{bold('🌐 DNS INFO')}")
        print("-" * 60)
        d = r["dns"]
        if d.get("ipv4"):
            print(f"  IPv4      : {d['ipv4']}")
        if d.get("ipv6"):
            print(f"  IPv6      : {', '.join(d['ipv6'])}")
        if d.get("hostname"):
            print(f"  FQDN      : {d['hostname']}")

    print(f"\n{cyan('=' * 60)}\n")


def format_json(results: list):
    """Return JSON string."""
    return json.dumps(results, indent=2, default=str)


def format_csv(results: list):
    """Return CSV string for security headers only."""
    output_lines = []
    fieldnames = [
        "url", "hostname", "scan_time",
        "header", "header_status", "header_value",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for r in results:
        if r.get("headers"):
            for hdr, info in r["headers"].items():
                writer.writerow({
                    "url": r["url"],
                    "hostname": r.get("hostname", ""),
                    "scan_time": r["scan_time"],
                    "header": hdr,
                    "header_status": info["status"],
                    "header_value": info.get("value", ""),
                })
    return buf.getvalue()


def format_html(results: list):
    """Generate a standalone HTML report."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = ""
    for r in results:
        rows += f"<tr><td colspan='3' class='section'>{html.escape(r['url'])}</td></tr>\n"
        if r.get("error"):
            rows += f"<tr><td>Error</td><td class='no'>{html.escape(r['error'])}</td><td></td></tr>\n"
        if r.get("headers"):
            for hdr, info in r["headers"].items():
                status = "yes" if info["status"] == "present" else "no"
                label = "✓" if info["status"] == "present" else "✗"
                val = html.escape(info.get("value", "")) if info["value"] else ""
                rows += f"<tr><td>{html.escape(hdr)}</td><td class='{status}'>{label}</td><td>{val}</td></tr>\n"
        if r.get("ssl") and r["ssl"].get("valid"):
            s = r["ssl"]
            rows += f"<tr><td>SSL: Subject</td><td colspan='2'>{html.escape(str(s.get('subject', '')))}</td></tr>\n"
            rows += f"<tr><td>SSL: Issuer</td><td colspan='2'>{html.escape(str(s.get('issuer', '')))}</td></tr>\n"
            rows += f"<tr><td>SSL: Expires</td><td colspan='2'>{html.escape(str(s.get('expires', '')))}</td></tr>\n"
            days = s.get("days_left")
            if days is not None:
                rows += f"<tr><td>SSL: Days Left</td><td colspan='2'>{days}</td></tr>\n"
        if r.get("ports"):
            open_ports = {p: d for p, d in r["ports"].items() if d.get("open")}
            for port in sorted(open_ports.keys()):
                rows += f"<tr><td>Port {port}</td><td class='yes'>Open</td><td>{html.escape(open_ports[port]['service'])}</td></tr>\n"
        if r.get("dns"):
            d = r["dns"]
            rows += f"<tr><td>DNS: IPv4</td><td colspan='2'>{html.escape(str(d.get('ipv4', '')))}</td></tr>\n"
            if d.get("ipv6"):
                rows += f"<tr><td>DNS: IPv6</td><td colspan='2'>{', '.join(d['ipv6'])}</td></tr>\n"

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Scan Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 20px; }}
  h1 {{ color: #58a6ff; }}
  .meta {{ color: #8b949e; font-size: 0.9em; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 20px; }}
  th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #21262d; }}
  th {{ background: #161b22; color: #58a6ff; }}
  .section {{ background: #161b22; font-weight: bold; color: #f0f6fc; }}
  .yes {{ color: #3fb950; font-weight: bold; }}
  .no {{ color: #f85149; font-weight: bold; }}
  .footer {{ margin-top: 30px; color: #8b949e; font-size: 0.85em; text-align: center; }}
</style>
</head>
<body>
<h1>🔒 Network Security Scan Report</h1>
<p class="meta">Generated: {html.escape(now)}</p>
<table>
<tr><th>Check</th><th>Status</th><th>Detail</th></tr>
{rows}
</table>
<div class="footer">Generated by <strong>Youssef Touba — Network Security Scanner</strong></div>
</body>
</html>"""
    return html_content


# ---------------------------------------------------------------------------
# URL loading
# ---------------------------------------------------------------------------

def load_urls(file_path: str) -> list[str]:
    """Read URLs from a file (one per line, ignoring blanks and comments)."""
    # Prevent path traversal attacks
    if ".." in file_path or file_path.startswith("/"):
        raise ValueError(f"Invalid file path: {file_path} — only relative paths without '..' are allowed")
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    with open(file_path) as f:
        urls = [
            line.strip()
            for line in f
            if line.strip() and not line.startswith("#")
        ]
    return urls


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        description="Network Security Scanner — check HTTP headers, SSL, ports, and DNS.",
        epilog="Example: python security_scanner.py example.com --ssl --ports --json",
    )
    parser.add_argument("urls", nargs="*", help="Target URL(s) to scan")
    parser.add_argument("-f", "--file", help="Scan URLs from a text file")
    parser.add_argument("--ssl", action="store_true", help="Check SSL/TLS certificate")
    parser.add_argument("--ports", action="store_true", help="Scan common open ports")
    parser.add_argument("--dns", action="store_true", help="Show DNS information")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show detailed output")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--csv", action="store_true", help="Output results as CSV")
    parser.add_argument("--html", action="store_true", help="Generate HTML report file")
    parser.add_argument("-o", "--output", help="Save output to file")
    return parser


def main():
    parser = build_parser()
    opts = parser.parse_args()

    # Collect targets
    targets = []
    if opts.file:
        if not os.path.isfile(opts.file):
            print(f"{red('✖ Error:')} File not found: {opts.file}", file=sys.stderr)
            sys.exit(1)
        targets.extend(load_urls(opts.file))
    targets.extend(opts.urls)

    if not targets:
        # Default fallback
        targets = ["yousseftouba.com"]

    # Run scans
    results = []
    for i, t in enumerate(targets):
        if len(targets) > 1:
            print(f"\n[{i + 1}/{len(targets)}] Scanning {t}...")
        result = scan_single(t, opts)
        results.append(result)

    # --- Output ---
    output_str = ""

    if opts.json:
        output_str = format_json(results)
    elif opts.csv:
        output_str = format_csv(results)
    elif opts.html:
        output_str = format_html(results)
        # Default filename if html output without -o
        if not opts.output:
            opts.output = "security_report.html"
    else:
        for r in results:
            print_console(r, verbose=opts.verbose)
        return

    # Write / print the structured output
    if opts.output:
        with open(opts.output, "w", encoding="utf-8") as f:
            f.write(output_str)
        print(f"{green('✓')} Saved report to {cyan(opts.output)}", file=sys.stderr)
    else:
        sys.stdout.write(output_str)
        sys.stdout.write("\n")


if __name__ == "__main__":
    main()
