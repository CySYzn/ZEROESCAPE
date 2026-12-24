# ZE-INC-001 — SSH honeypot session reconstruction

**Analyst:** Yazan Abu Mahmoud (Y2Z3)  
**Date:** 24 December 2026  
**Status:** Closed — authorized isolated lab exercise  
**Session:** 13e61d3030b5

## Executive summary
A Kali client connected to Cowrie, authenticated to the emulated root account and entered discovery and file-related commands. Wazuh correlated the session and emitted 17 alerts, including 14 command-input events. Raw Cowrie events recorded a failed network-discovery command and a failed download. There is no evidence of successful download or compromise of a real operating system.

| Attribute | Value |
|---|---|
| Source | 10.77.77.101:59370 |
| Destination | 10.77.77.20:2222 |
| SSH client | SSH-2.0-OpenSSH_10.3p1 Debian-4 |
| HASSH | eeca2460550b9ded084ecf2f70a75356 |
| Sensor | ze-honeypot |
| Raw events | 27 |
| SIEM alerts | 17 |
| TTY duration | 49.484 s |
| Full source-event span | about 53.02 s |

## Timeline (Cowrie UTC)
Wazuh timestamps use the -0500 offset and show small differences from raw timestamps. Correlate by session ID and normalized time; the TTY duration covers the shell, not the full connection.

| 24 Dec, UTC | Observation | Interpretation |
|---|---|---|
| 20:34:07.426 | SSH session opened | Connection captured |
| 20:34:10.951 | Decoy root login succeeded | Emulated authentication, not real root access |
| 20:34:17–21 | whoami, hostname, uname -a | User and system discovery |
| 20:34:23.674 | ip addr failed | Attempt captured despite command failure |
| 20:34:31.173 | ifconfig | Network discovery |
| 20:34:34.568 | ls -la | File and directory discovery |
| 20:34:38.056 | cat /etc/passwd | Local account discovery in the emulated host |
| 20:34:47.674 | cowrie.session.file_download.failed | Download attempt to example.invalid failed |
| 20:34:51–57 | Miscellaneous input, touch, chmod | Permission-change intent, some input noise |
| 20:35:00.448 | Session terminated | Raw and TTY closing events saved |

ATT&CK annotations: T1059.004 (5), T1082 (2), T1016 (2), T1222.002 (1), T1105 (1), T1087.001 (1), T1083 (1), T1033 (1). A stray V and blank input were generic alerts, not necessarily useful adversary actions.

## Integrity and observables
A filtered session JSON, copied original TTY and TSV timeline were hashed; all three SHA256 verification checks returned OK. Cowrie's event hash may differ from the complete recording-file hash. Public video is a derivative demonstration, not original verified TTY bytes. The privately retained raw artifacts are not included.

![Timeline](../evidence/screenshots/10-forensic-timeline.webp)
![Integrity check](../evidence/screenshots/12-sha256-verification.webp)

Private addresses are lab observables; HASSH fingerprints client behavior, not identity. The test URL uses example.invalid; no malicious public IOC was established. The Google DNS lookup was separate API testing and high-risk CTI responses were synthetic.

## Follow-up
Tune blank commands, separate observed input from confirmed effects, retain private evidence under ACLs, and test rotation, service recovery, cache persistence and egress restrictions before expanding the deployment.

## Read-only investigation queries

Run on the manager using the locally retained alerts file, without copying sensitive full logs into a public repository:

```bash
sudo jq -r 'select(.data.session == "13e61d3030b5") | [.timestamp,.rule.id,.rule.level,.rule.description] | @tsv' /var/ossec/logs/alerts/alerts.json
sudo jq -r 'select(.data.session == "13e61d3030b5") | .rule.mitre.id[]?' /var/ossec/logs/alerts/alerts.json | sort | uniq -c | sort -nr
```

On the honeypot, use the original source log and restricted evidence directory. Export raw source events privately and preserve source recordings, then create a manifest with sha256sum and verify it with sha256sum -c. For publication, create a separate allowlisted view with timestamp, eventid, session, source/destination, and permitted command text; never export passwords, raw authentication messages, or full logs.
