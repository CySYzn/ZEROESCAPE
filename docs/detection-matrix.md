# Detection & validation matrix

Wazuh 4.14.9; built-in JSON decoder. Two base rules are excluded from the 20 specific rule count.

| Rule | Level | Detection | ATT&CK | Validation |
|---|---:|---|---|---|
| 100900 | 0 | Cowrie base | — | Parent |
| 100901 | 3 | Connection | — | Live |
| 100902 | 5 | Failed login | — | Live |
| 100903 | 10 | Decoy login | — | Live + unit |
| 100904 | 7 | Shell command input | T1059.004 | Live |
| 100905 | 8 | System info | T1082 | Live + unit |
| 100906 | 8 | User discovery | T1033 | Live |
| 100907 | 8 | Local account discovery | T1087.001 | Live + unit |
| 100908 | 10 | 5 failures from same src_ip in 60 s | T1110 | 2 live triggers |
| 100909 | 3 | Session closed | — | Live |
| 100910 | 10 | Potential download | T1105 | Live + unit |
| 100911 | 8 | Network discovery | T1016 | Live + unit |
| 100912 | 7 | File discovery | T1083 | Live + unit |
| 100913 | 10 | Cron-related activity | T1053.003 | Synthetic logtest only |
| 100914 | 8 | Permission modification attempt | T1222.002 | Live + unit |
| 100915 | 12 | Potential log removal | T1070.002 | Synthetic logtest only |
| 100916 | 12 | History removal attempt | T1070.003 | Synthetic logtest only |
| 100920 | 3 | CTI base | — | Parent |
| 100921 | 3 | Non-public IP skipped | — | Live/automated |
| 100922 | 3 | Public reputation | — | Actual API test + live ingestion |
| 100923 | 10 | Abuse confidence ≥80 | — | Synthetic live ingestion |
| 100924 | 10 | VT malicious verdict(s) | — | Synthetic live ingestion |

ATT&CK labels possible behaviors, not successful compromise. Severity thresholds are analyst-defined. The generic rule can match blank input.

## Validation examples
Enter one JSON event per line in wazuh-logtest:
```json
{"eventid":"cowrie.login.success","src_ip":"10.77.77.101","username":"root"}
{"eventid":"cowrie.command.input","src_ip":"10.77.77.101","input":"uname -a"}
{"event_type":"zeroescape.cti","indicator":"10.77.77.101","classification":"non_public_address","test_event":true}
{"event_type":"zeroescape.cti","indicator":"192.0.2.10","classification":"public_ip","abuseipdb":{"abuse_confidence_score":95},"virustotal":{"analysis_stats":{"malicious":0}},"test_event":true}
{"event_type":"zeroescape.cti","indicator":"192.0.2.20","classification":"public_ip","abuseipdb":{"abuse_confidence_score":0},"virustotal":{"analysis_stats":{"malicious":15}},"test_event":true}
```
192.0.2.0/24 addresses are documentation-only synthetic fixtures; classification is manually supplied, not an actual public lookup. The screenshots reflect original lab validation. Packaged XML has been syntax-checked, not redeployed to Wazuh.
