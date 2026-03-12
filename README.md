# 🍯 HoneyNet — Attacker Profiling Honeypot

> A multi-service honeypot that captures, profiles, and visualizes real-world attacker behavior.  
> Built for cybersecurity research, threat intelligence, and portfolio demonstration.

⚠️ **FOR AUTHORIZED RESEARCH AND EDUCATIONAL USE ONLY. Deploy only in environments you own or have explicit permission to monitor.**

---

## Features

| Module | Description |
|--------|-------------|
| **SSH Honeypot** | Simulates OpenSSH, captures credentials, public keys, and post-auth shell commands |
| **HTTP Honeypot** | Simulates Apache/PHP, detects web scanners, path traversal, and sensitive endpoint probing |
| **Attacker Profiler** | Aggregates per-IP behavior, calculates risk scores (0–100), auto-tags attack patterns |
| **GeoIP Lookup** | Resolves IPs to country, city, ISP, and ASN with local caching |
| **IOC Report** | Exports structured threat intel: malicious IPs, credential pairs, fingerprints, paths |
| **Dashboard** | Real-time web UI showing live events, top attackers, credential heatmaps, and geo map |

---

## Architecture

```
                     ┌──────────────┐
           SSH:2222  │ SSH Honeypot │──┐
                     └──────────────┘  │    ┌────────────────┐    ┌──────────────┐
                                       ├───►│ AttackerProfiler│───►│  Dashboard   │
                     ┌──────────────┐  │    │   (profiles.json)│    │  API :5000   │
          HTTP:8080  │HTTP Honeypot │──┘    └────────────────┘    └──────┬───────┘
                     └──────────────┘              │                     │
                                              ┌────▼─────┐      ┌────────▼───────┐
                                              │GeoIP Cache│      │  index.html    │
                                              └──────────┘      │  (browser UI)  │
                                                                 └────────────────┘
```

---

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run all services
```bash
python main.py
```

### 3. Open the dashboard
Open `dashboard/index.html` in your browser.  
The dashboard auto-polls `http://localhost:5000` every 15 seconds.

### 4. Run modules individually
```bash
python main.py --ssh-only            # SSH honeypot only
python main.py --http-only           # HTTP honeypot only
python main.py --dashboard-only      # Dashboard API only
python main.py --ssh-port 22 --http-port 80  # Custom ports (requires root)
```

### 5. Generate reports
```bash
python -c "from analyzer.reporter import ReportGenerator; from analyzer.profiler import AttackerProfiler; ReportGenerator(AttackerProfiler()).generate_summary_report()"
```

---

## Project Structure

```
honeypot-project/
├── main.py                    # Launcher — starts all services
├── requirements.txt
├── honeypot/
│   ├── ssh_honeypot.py        # Paramiko-based fake SSH server
│   └── http_honeypot.py       # Fake Apache/PHP web server
├── analyzer/
│   ├── profiler.py            # Core: per-IP profiling + risk scoring
│   ├── geoip.py               # IP → country/city/ASN resolution
│   └── reporter.py            # IOC + summary report generation
├── dashboard/
│   ├── api.py                 # REST API serving profile data
│   └── index.html             # Live web UI dashboard
├── logs/                      # Auto-created: honeypot.log, profiles.json, geoip_cache.json
└── reports/                   # Auto-created: IOC reports, blocklists
```

---

## Risk Scoring

Each attacker IP is assigned a risk score from 0–100:

| Factor | Max Points |
|--------|-----------|
| Connection frequency | 20 |
| Credential attempts | 30 |
| Post-auth commands | 25 |
| Sensitive path hits | 20 |
| Root account targeting | +5 |

**Tags** are auto-assigned: `brute-force`, `default-credentials`, `post-exploit-activity`, `recon-commands`, `web-scanner`, `pubkey-spray`, `targets-privileged-accounts`

---

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /api/stats` | Aggregate stats: totals, top creds, tag distribution |
| `GET /api/attackers` | All attacker profiles |
| `GET /api/top` | Top 10 by risk score |
| `GET /api/attacker/<ip>` | Single IP profile |
| `GET /api/report` | Generate + return summary report |
| `GET /api/ioc` | Generate + return IOC report |
| `GET /api/blocklist` | Export high-risk IP blocklist |

---

## Deployment Tips

- **VM / VPS recommended** — never run on your main machine
- Use `iptables` to redirect port 22 → 2222 and port 80 → 8080 to capture real traffic
- Run with `screen` or `systemd` for persistence
- Rotate logs and cap `profiles.json` size for long-running deployments
- Consider adding Fail2Ban integration to auto-block confirmed attackers

---

## Extending the Project

Ideas to take this further:

- [ ] Add a **Telnet honeypot** (popular with IoT botnet scanners)
- [ ] Integrate with **Shodan** to cross-reference attacker IPs
- [ ] Export IOCs in **STIX/TAXII format** for industry-standard threat intel sharing
- [ ] Add **email alerts** for high-risk events
- [ ] Build a **C2 traffic detector** as a companion blue-team tool

---

## Legal Disclaimer

This project is for **educational purposes and authorized security research only**.  
Deploying honeypots to capture unsolicited traffic on public IPs may be subject to local laws.  
The author is not responsible for misuse. Always ensure you have authorization to monitor any network or system.
