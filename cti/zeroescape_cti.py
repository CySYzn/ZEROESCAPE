"""IP reputation enrichment for the isolated ZEROESCAPE lab."""
import ipaddress
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests
# The example uses simple KEY=value lines; environment variables take precedence.
env_path = Path(__file__).with_name(".env")
if env_path.is_file():
    for line in env_path.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() in {"ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY"}:
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY")
VT_KEY = os.getenv("VIRUSTOTAL_API_KEY")


def abuseipdb_check(ip):
    if not ABUSE_KEY:
        return {"status": "API key missing"}
    response = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSE_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=15,
    )
    response.raise_for_status()
    data = response.json()["data"]
    return {
        "abuse_confidence_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
    }


def virustotal_check(ip):
    if not VT_KEY:
        return {"status": "API key missing"}
    response = requests.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": VT_KEY},
        timeout=15,
    )
    response.raise_for_status()
    data = response.json()["data"]["attributes"]
    return {
        "analysis_stats": data.get("last_analysis_stats"),
        "reputation": data.get("reputation"),
        "country": data.get("country"),
        "as_owner": data.get("as_owner"),
    }


def enrich_ip(ip):
    result = {
        "indicator": ip,
        "type": "ip",
        "cti_timestamp": datetime.now(timezone.utc).isoformat(),
    }
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        result["status"] = "invalid_ip"
        return result
    if not address.is_global or address.is_multicast:
        result["classification"] = "non_public_address"
        result["status"] = "external_lookup_skipped"
        return result
    result["classification"] = "public_ip"
    for name, provider in [
        ("abuseipdb", abuseipdb_check),
        ("virustotal", virustotal_check),
    ]:
        try:
            result[name] = provider(str(address))
        except (requests.RequestException, KeyError, ValueError, TypeError):
            result[name] = {"status": "lookup_failed"}
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python zeroescape_cti.py IP")
    print(json.dumps(enrich_ip(sys.argv[1]), indent=2))
