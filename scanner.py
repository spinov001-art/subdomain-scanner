#!/usr/bin/env python3
"""Subdomain Scanner — discover subdomains via CT logs, DNS, and web archives."""
import requests
import socket
import sys
import json
import argparse
from concurrent.futures import ThreadPoolExecutor

COMMON_SUBDOMAINS = [
    'www', 'mail', 'ftp', 'admin', 'api', 'dev', 'staging', 'test',
    'blog', 'shop', 'app', 'portal', 'secure', 'vpn', 'remote',
    'cdn', 'static', 'assets', 'img', 'images', 'media', 'docs',
    'help', 'support', 'status', 'monitor', 'dashboard', 'panel',
    'login', 'auth', 'sso', 'oauth', 'id', 'accounts', 'signup',
    'db', 'database', 'mysql', 'postgres', 'redis', 'mongo',
    'git', 'gitlab', 'github', 'ci', 'jenkins', 'deploy',
    'ns1', 'ns2', 'dns', 'mx', 'smtp', 'pop', 'imap',
    'staging', 'uat', 'qa', 'sandbox', 'demo', 'beta', 'alpha',
    'm', 'mobile', 'web', 'cloud', 'internal', 'intranet',
    'proxy', 'gateway', 'lb', 'edge', 'node', 'worker',
]

def ct_scan(domain):
    """Query Certificate Transparency logs via crt.sh."""
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=15
        )
        if resp.status_code == 200:
            data = resp.json()
            subs = set()
            for entry in data:
                name = entry.get('name_value', '')
                for n in name.split('\n'):
                    n = n.strip().lower()
                    if n.endswith(domain) and '*' not in n:
                        subs.add(n)
            return subs
    except Exception:
        pass
    return set()

def dns_brute(domain):
    """DNS brute-force with common subdomain names."""
    found = set()
    
    def check(sub):
        fqdn = f"{sub}.{domain}"
        try:
            socket.gethostbyname(fqdn)
            return fqdn
        except socket.gaierror:
            return None
    
    with ThreadPoolExecutor(max_workers=20) as pool:
        results = pool.map(check, COMMON_SUBDOMAINS)
        for r in results:
            if r:
                found.add(r)
    
    return found

def wayback_scan(domain):
    """Check Wayback Machine for historical subdomains."""
    try:
        resp = requests.get(
            f"https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=json&fl=original&collapse=urlkey&limit=500",
            timeout=15
        )
        if resp.status_code == 200:
            data = resp.json()
            subs = set()
            for entry in data[1:]:  # Skip header
                url = entry[0]
                if '://' in url:
                    host = url.split('://')[1].split('/')[0].split(':')[0].lower()
                    if host.endswith(domain):
                        subs.add(host)
            return subs
    except Exception:
        pass
    return set()

def main():
    p = argparse.ArgumentParser(description="Subdomain Scanner")
    p.add_argument('domain', help='Target domain')
    p.add_argument('--output', help='Output JSON file')
    p.add_argument('--json', action='store_true', dest='json_out')
    p.add_argument('--no-dns', action='store_true', help='Skip DNS brute-force')
    args = p.parse_args()
    
    domain = args.domain.lower().strip()
    all_subs = set()
    
    print(f"Subdomain Scanner — {domain}")
    print("=" * 40)
    
    # CT logs
    print("\n[1/3] Certificate Transparency (crt.sh)...")
    ct_subs = ct_scan(domain)
    print(f"  Found {len(ct_subs)} subdomains")
    all_subs.update(ct_subs)
    
    # DNS brute-force
    if not args.no_dns:
        print(f"\n[2/3] DNS brute-force ({len(COMMON_SUBDOMAINS)} names)...")
        dns_subs = dns_brute(domain)
        print(f"  Found {len(dns_subs)} subdomains")
        all_subs.update(dns_subs)
    
    # Wayback
    print("\n[3/3] Web Archive...")
    wb_subs = wayback_scan(domain)
    print(f"  Found {len(wb_subs)} subdomains")
    all_subs.update(wb_subs)
    
    # Results
    sorted_subs = sorted(all_subs)
    
    print(f"\nTotal unique subdomains: {len(sorted_subs)}")
    for sub in sorted_subs:
        print(f"  {sub}")
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump({"domain": domain, "subdomains": sorted_subs, "count": len(sorted_subs)}, f, indent=2)
        print(f"\nSaved to {args.output}")
    
    if args.json_out:
        print(json.dumps(sorted_subs, indent=2))

if __name__ == '__main__':
    main()
