# Deployment notes

Use only authorized isolated lab systems. Take backups and check rule ID collisions before changing a shared Wazuh manager; a restart temporarily interrupts monitoring. Do not expose the honeypot to the public internet or route its lab network into university or production networks.

1. Create VirtualBox Internal Network ZEROESCAPE-LAB, 10.77.77.0/24. Lab addresses: Kali .101, ZE-HONEYPOT .20, Wazuh .100. Reserve/static assign stable addresses for honeypot and manager before relying on them across reboots. Leave old adapters/configurations untouched.
2. Install Cowrie under an unprivileged dedicated user following its upstream install documentation. Use the supplied override adapted to your interface. SSH decoy listens on TCP/2222; keep real administration separate. Use disposable lab test credentials only.
3. Install a Wazuh agent compatible with the manager (lab: 4.14.9). Enroll ZE-HONEYPOT and verify TCP/1514, TCP/1515. Merge the supplied localfile snippets into existing agent configuration; do not replace ossec.conf. Create CTI file before enabling collection. Validate with wazuh-logcollector -t.
4. Copy the two ZEROESCAPE manager XML files only after checking rule IDs against existing rules. Keep backups outside the active rules directory. Validate with wazuh-analysisd -t and check exit code before restart. Test representative JSON with wazuh-logtest.
5. Copy the CTI directory to /home/zeadmin/zeroescape-cti. Create venv and install dependencies. Copy .env.example to .env, supply your own keys and set mode 600. Provide controlled HTTPS egress only for reputation lookups. Never commit keys.
6. Make CTI destination log owned by zeadmin:wazuh, mode 640. Grant traverse-only ACL on Cowrie log parent directories and read-only access to cowrie.json (screenshot 18). Verify READ OK and WRITE DENIED. Review defaults/rotation carefully since default ACLs can expose other new log files.
7. Run python cti_monitor.py from venv. Open two authorized SSH connections to the decoy; successful login not required. Expect cache miss then hit with distinct session IDs. Stop manual monitor; install supplied systemd unit at /etc/systemd/system/zeroescape-cti.service. Adapt paths if needed, run daemon-reload and enable --now zeroescape-cti. Verify service status, journal and fresh Wazuh events.
8. Recreate dashboard using dashboard.md.

## Observed troubleshooting
- TCP connected but no ACK: manager restart restored connection. Verify manager service/socket health before re-enrolling or deleting databases.
- CTI rule startup error: static Wazuh field status was invalid within a dynamic field condition. Rule 100921 was corrected to classification. The invalid rule prevented startup; no database corruption was established.
- Public-IP alert matched in logtest. A replay without top-level timestamp produced a live alert; underlying cause not isolated. CTI code now names the field cti_timestamp.
- ACL limited inotify directory watching; tail fell back to polling and successfully processed events. No need to widen privilege solely to remove warning.
- New index pattern made custom fields visible without reindexing.

Maintain isolation, restrict raw log access, consider cache/rate limit/rotation failure modes and do not treat these settings as a production hardening baseline.
