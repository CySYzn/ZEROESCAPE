# ZEROESCAPE
**Live Honeypot SOC · Detection Engineering · Digital Forensics · Automated Threat Intelligence**

> Threats can hide, but cannot escape.

Built by [Yazan Abu Mahmoud (Y2Z3)](https://y2z3.me/) in December 2026. ZEROESCAPE connects an emulated SSH honeypot to a SIEM, detects suspicious behavior, reconstructs sessions from original telemetry, and enriches source IP observables with Python.

**Scope:** an isolated, authorized VirtualBox lab. All attack traffic was simulated. No internet-facing honeypot or actual external compromise is claimed. The 8.8.8.8 lookup was an API integration check, and high-risk CTI responses were synthetic test events.

![ZEROESCAPE SOC Dashboard](evidence/screenshots/22-final-dashboard.webp)

## Results

| Metric | Observed result |
| --- | --- |
| Custom honeypot detections | 16: 13 end-to-end with Cowrie events, 3 synthetic log tests only |
| CTI branches | 4/4 validated through live ingestion (two synthetic high-risk inputs) |
| Brute-force correlation | 2 triggers in a ten-failure exercise; first trigger on fifth attempt |
| ATT&CK | 12 unique technique/sub-technique IDs in authored honeypot rules |
| Investigated session | 17 SIEM alerts; 27 raw events; 49.484 s of TTY recording |
| Dashboard snapshot | 77 alerts; 10 SSH connections; 1 unique lab source IP; 11 level ≥10 alerts; 12 panels |

These are lab-test counts rather than confirmed attacks, unique incidents, or real adversaries. Correlation can replace a base authentication alert.

## Recorded demo

[Watch the actual Cowrie terminal-session replay (48 seconds, MP4)](evidence/demo/zeroescape-session-replay.mp4). This shows playlog replaying a recorded session; it is not a fresh attack. The portfolio includes the playable video and a separate interactive reconstruction.

## Architecture
```mermaid
flowchart LR
    K["Kali • 10.77.77.101"] -->|"SSH 2222 • isolated lab"| H["ZE-HONEYPOT • 10.77.77.20"]
    H --> C["Cowrie JSON + TTY"]
    C --> A["Wazuh agent 005"]
    C --> P["Python CTI monitor"]
    P --> F{"Public IP?"}
    F -->|"No: skip lookup"| L["cti.json"]
    F -->|"Yes: reputation"| T["AbuseIPDB + VirusTotal"]
    T --> L
    L --> A
    A -->|"TCP/1514"| W["Wazuh manager • 10.77.77.100"]
    W --> D["Indexer + SOC dashboard"]
    C --> E["Evidence export • jq / playlog / SHA256"]
```
- VirtualBox Internal Network ZEROESCAPE-LAB (10.77.77.0/24); three VMs only. Real SSH administration was separated from the emulated service and locally forwarded.
- **Honeypot:** Ubuntu Server 24.04, Cowrie (development build), SSH-only on TCP/2222.
- **SIEM:** Wazuh 4.14.9, built-in JSON decoder, custom XML rules and source-IP correlation.
- **DFIR:** jq, session ID, SSH client and HASSH, TTY replay, SHA256 verification.
- **CTI:** Python, AbuseIPDB, VirusTotal, private-IP filtering, 24-hour in-memory cache, least-privilege ACL, systemd startup/restart.

## Repository map

| Path | Contents |
| --- | --- |
| [config/cowrie](config/cowrie) | Cowrie settings and disposable credential template |
| [config/wazuh](config/wazuh) | Custom rules and agent ingestion snippets |
| [cti](cti) | CTI monitor, lookup code, systemd unit and environment template |
| [tests](tests) | Offline tests of validation, mock API results and cache/session behavior |
| [docs/deployment.md](docs/deployment.md) | Deployment notes and troubleshooting |
| [docs/detection-matrix.md](docs/detection-matrix.md) | Full coverage and validation method |
| [docs/incident-report.md](docs/incident-report.md) | ZE-INC-001 technical case report |
| [docs/dashboard.md](docs/dashboard.md) | Dashboard panel and index-pattern reference |
| [evidence](evidence) | Selected screenshots, extracted observables and recorded replay |

Packaged code is reconstructed from the documented lab; not byte-for-byte exported VM sources. CTI publication code adds bounded cache, simple protected environment-file loading, input/error handling and offline tests. It has not been redeployed to the original lab.

## Evidence highlights

### Detection and correlation
![Rule validation](evidence/screenshots/06-rule-validation.webp)
![Brute-force correlation](evidence/screenshots/07-brute-force-correlation.webp)

### Digital forensics
![Session timeline and ATT&CK distribution](evidence/screenshots/10-forensic-timeline.webp)
![Three original evidence files verified with SHA256](evidence/screenshots/12-sha256-verification.webp)

### Threat intelligence
![Private IP filtering and real Google DNS reputation lookup](evidence/screenshots/16-cti-api-test.webp)
![Automated CTI alerts including cache miss and hits](evidence/screenshots/19-automated-cti-alerts.webp)
![Enabled and active systemd service](evidence/screenshots/20-systemd-service.webp)

## Offline validation

```bash
python -m pip install -r cti/requirements.txt
python -m unittest discover -s tests -v
python cti/zeroescape_cti.py 10.77.77.101
```
Private IPs are never sent to reputation APIs. Public enrichment requires your own protected .env keys. See deployment notes.

## Limitations
- Command regexes identify input/intent, not successful execution. Blank inputs were observed as noisy alerts. Download failed in the investigated session.
- A single lab source does not validate production-scale or internet-facing monitoring. Reputation signals are investigative leads, not attribution.
- Cache is process-local, and monitoring is for new sessions only. Test log rotation, rate limits, stable addressing, egress restrictions and service recovery before expanding.
- Original evidence, raw login logs, actual credentials, private keys and API secrets are not published. A hash-verification screenshot is not a substitute for the original evidence artifacts.
- Dashboard is documented rather than exported as saved objects, because no saved-object export was provided.

**Yazan Abu Mahmoud / Y2Z3** — [Portfolio](https://y2z3.me/) · [GitHub](https://github.com/CySYzn) · [LinkedIn](https://www.linkedin.com/in/yazan-abu-mahmoud-6b0716350/)
