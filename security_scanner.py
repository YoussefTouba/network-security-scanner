#!/usr/bin/env python3
"""
Simple Network Security Scanner
Basic HTTP security headers check
Author: Youssef Touba
"""

import urllib.request
import sys

HEADERS_TO_CHECK = {
    'Strict-Transport-Security': '✅ HSTS enabled - forces HTTPS',
    'X-Frame-Options': '✅ Clickjacking protection',
    'X-Content-Type-Options': '✅ MIME sniffing protection',
    'Content-Security-Policy': '✅ CSP header found',
    'X-XSS-Protection': '✅ XSS protection header',
}

def scan_website(url):
    """Check security headers of a website."""
    if not url.startswith('http'):
        url = 'https://' + url
    
    print(f"\n🔍 Scanning: {url}")
    print("=" * 50)
    
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'SecurityScanner/1.0'})
        response = urllib.request.urlopen(req, timeout=10)
        headers = dict(response.headers)
        
        found = 0
        for header, message in HEADERS_TO_CHECK.items():
            if header in headers:
                print(f"  {message:40s} ✓")
                found += 1
            else:
                print(f"  ⚠️  Missing: {header:30s} ✗")
        
        print(f"\n📊 Score: {found}/{len(HEADERS_TO_CHECK)} security headers found")
        
        if found == len(HEADERS_TO_CHECK):
            print("🟢 Excellent security posture!")
        elif found >= 3:
            print("🟡 Good, but room for improvement")
        else:
            print("🔴 Needs improvement - consider adding security headers")
            
    except Exception as e:
        print(f"❌ Error scanning {url}: {e}")

if __name__ == '__main__':
    target = sys.argv[1] if len(sys.argv) > 1 else 'yousseftouba.com'
    scan_website(target)
