# SOC dashboard

**ZEROESCAPE | SOC & Threat Intelligence** — Last 24 hours snapshot: 77 alerts, 10 SSH connections, one unique source IP, 11 level ≥10 alerts. Includes synthetic CTI tests. Optional refresh every 10 seconds.

Global DQL: agent.id:"005" AND rule.groups:"zeroescape"

| Panel | Type | Filter / aggregation |
|---|---|---|
| ZE-01 Total Alerts | Metric | Count |
| ZE-02 SSH Connections | Metric | Count, rule.id 100901 |
| ZE-03 Unique Source IPs | Metric | Unique count data.src_ip, rule.id 100901 |
| ZE-04 High-Severity Alerts | Metric | Count, rule.level >= 10 |
| ZE-05 Attack Timeline | Line | Count by timestamp date histogram |
| ZE-06 Authentication Activity | Donut | Filters 100902, 100903 |
| ZE-07 ATT&CK Techniques | Horizontal bar | Terms rule.mitre.id |
| ZE-08 Top Commands | Table | Terms data.input; eventid cowrie.command.input |
| ZE-09 Top Source IPs | Horizontal bar | Terms data.src_ip, rule.id 100901 |
| ZE-10 CTI Reputation Results | Donut | Filters 100921–100924 |
| ZE-11 CTI Cache Performance | Donut | Terms data.cache_hit on automated CTI |
| ZE-12 Recent Alerts | Saved search | timestamp, rule.id, rule.level, rule.description, data.src_ip, data.session, data.session_id, data.indicator, rule.mitre.id |

Custom fields were confirmed via read-only field capabilities. Creating a new **index pattern** (wazuh-alerts-4.x-*, timestamp as time field) resolved the UI field list without modifying underlying mappings or reindexing. Do not publish password, full_log, or raw _source columns. No saved-object export was supplied; recreate with this guide.

![Dashboard](../evidence/screenshots/22-final-dashboard.webp)
