# check2

IP & domain intelligence tool that queries multiple threat intelligence sources in parallel and produces a consolidated report.

Give it an IP address or domain name, and it will resolve, probe, and query 22 modules covering DNS, geolocation, certificates, blacklists, threat intel feeds, and more. Results are displayed in the terminal and saved as a self-contained HTML report.

## Features

- **22 intelligence modules** running in parallel where possible
- **HTML reports** with a dark theme, saved to `reports/` with an auto-updating index page
- **JSON output** (`--json`) for piping into other tools
- **Flexible targeting** — accepts IPs, domains, or URLs (protocol and path are stripped automatically)
- **Modular** — run everything, pick a group (`-p` probes, `-t` threat intel, `-l` lists), or cherry-pick individual modules

## Modules

| Category | Module | Source | API key |
|---|---|---|---|
| Local | DNS Resolve | dnspython | — |
| Local | GeoIP | ip-api.com | — |
| Local | WHOIS | python-whois / ipwhois | — |
| Local | Email Security | SPF / DMARC / DKIM | — |
| Local | Certificate Transparency | crt.sh | — |
| Probe | Ping | ICMP | — |
| Probe | Port Scan | TCP connect | — |
| Probe | HTTP Headers | Target web server | — |
| Probe | SSL Certificate | TLS handshake | — |
| Probe | Security Headers | Target web server | — |
| Probe | Infrastructure | CDN/WAF detection | — |
| Intel | VirusTotal | virustotal.com | Required |
| Intel | Passive DNS | VirusTotal resolutions | Required |
| Intel | AbuseIPDB | abuseipdb.com | Required |
| Intel | Shodan | shodan.io | Required |
| Intel | GreyNoise | greynoise.io | Required |
| Intel | AlienVault OTX | otx.alienvault.com | Required |
| Intel | URLhaus | urlhaus.abuse.ch | Required |
| Intel | ThreatFox | threatfox.abuse.ch | Required |
| Intel | urlscan.io | urlscan.io | Optional |
| Intel | Google Safe Browsing | safebrowsing.googleapis.com | Required |
| List | DNS Blacklists | Multiple DNSBLs | — |

## Installation

Requires **Python 3.11+**.

```bash
# Clone the repository
git clone https://github.com/anttikurittu/check2.git
cd check2

# Install in editable mode
pip install -e ".[full]"

# Copy the example env file and add your API keys
cp .env.example .env
```

The `[full]` extra installs `python-whois` and `ipwhois` for richer WHOIS output. The tool works without them but the WHOIS module will be limited.

## Configuration

API keys are read from a `.env` file in the project root. Copy `.env.example` to `.env` and fill in the keys you have:

```ini
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
SHODAN_API_KEY=your_key_here
GOOGLE_SAFE_BROWSING_KEY=your_key_here
GREYNOISE_API_KEY=your_key_here
ALIENVAULT_OTX_KEY=your_key_here
ABUSECH_AUTH_KEY=your_key_here
URLSCAN_API_KEY=your_key_here
```

All keys are optional. Modules without a configured key are skipped automatically. The tool is still useful with zero API keys — local and probe modules work without any configuration.

## Usage

```bash
# Run all modules against a domain
check2 example.com

# Run all modules against an IP
check2 8.8.8.8

# URLs work too (protocol and path are stripped)
check2 https://example.com/path/page

# Run only probe modules (ping, port scan, headers, cert, sec headers, infra)
check2 example.com -p

# Run only threat intelligence modules
check2 example.com -t

# Run specific modules
check2 example.com --dns --whois --vt --abuse

# JSON output (suppresses terminal, still generates HTML report)
check2 example.com --json

# JSON output without HTML report
check2 example.com --json --no-report

# Suppress the ASCII banner
check2 example.com --no-banner
```

### Individual module flags

| Flag | Module |
|---|---|
| `--ping` | Ping |
| `--ports` | Port Scan |
| `--headers` | HTTP Headers |
| `--cert` | SSL Certificate |
| `--dns` | DNS Resolve |
| `--geo` | GeoIP |
| `--whois` | WHOIS |
| `--email` | Email Security |
| `--sec-headers` | Security Headers |
| `--ct` | Certificate Transparency |
| `--infra` | Infrastructure Detection |
| `--vt` | VirusTotal |
| `--pdns` | Passive DNS |
| `--abuse` | AbuseIPDB |
| `--shodan` | Shodan |
| `--greynoise` | GreyNoise |
| `--otx` | AlienVault OTX |
| `--urlhaus` | URLhaus |
| `--urlscan` | urlscan.io |
| `--threatfox` | ThreatFox |
| `--safebrowsing` | Google Safe Browsing |
| `--dnsbl` | DNS Blacklists |

## HTML Reports

Every run saves a self-contained HTML report to the `reports/` directory. An `index.html` page is maintained automatically with links to all previous reports.

Suppress report generation with `--no-report`.

## JSON Output

Use `--json` to get structured JSON on stdout. Terminal output is suppressed so the JSON stays clean. The HTML report is still generated unless `--no-report` is also specified.

```bash
# Pipe JSON to jq
check2 example.com --json | jq '.modules[] | select(.status == "error")'

# Save JSON to a file
check2 example.com --json --no-report > result.json
```

## License

MIT
