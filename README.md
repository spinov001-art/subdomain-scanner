# Subdomain Scanner

Discover subdomains of any domain using multiple techniques: DNS brute-force, certificate transparency logs, and web archives.

## Quick Start

```bash
pip install requests
python scanner.py example.com
python scanner.py example.com --output results.json
```

## Techniques Used

1. **Certificate Transparency** — Queries crt.sh for SSL certificates
2. **DNS Brute-force** — Tests common subdomain names
3. **Web Archive** — Checks Wayback Machine for historical subdomains
4. **SecurityTrails API** — Optional, requires free API key

## Example Output

```
Subdomain Scanner — example.com
================================
Source: Certificate Transparency (crt.sh)
  Found 23 subdomains

Source: DNS Brute-force (top 1000 names)
  Found 8 subdomains

Source: Web Archive
  Found 5 subdomains

Total unique subdomains: 31
  api.example.com
  admin.example.com
  staging.example.com
  dev.example.com
  mail.example.com
  ...
```

## Related

- [awesome-devsec-tools](https://github.com/spinov001-art/awesome-devsec-tools) — Full security toolkit
- [CORS Misconfiguration Scanner](https://github.com/spinov001-art/cors-misconfiguration-scanner) — CORS testing
- [Security Headers Checker](https://github.com/spinov001-art/security-headers-checker) — Security headers audit

## License

MIT
