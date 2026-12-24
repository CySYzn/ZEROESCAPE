"""Monitor Cowrie connection events; write newline-delimited CTI JSON."""
import json
import subprocess
import time
from datetime import datetime, timezone
from zeroescape_cti import enrich_ip

COWRIE_LOG = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"
CTI_LOG = "/var/log/zeroescape/cti.json"
CACHE_TTL = 86400
CACHE_MAX = 4096
cache = {}


def process_connection(event):
    if event.get("eventid") != "cowrie.session.connect":
        return None
    ip = event.get("src_ip")
    if not ip:
        return None
    now = time.monotonic()
    cached = ip in cache and now - cache[ip][0] < CACHE_TTL
    if cached:
        result = cache[ip][1].copy()
    else:
        result = enrich_ip(ip)
        failed = any(
            result.get(p, {}).get("status") in {"lookup_failed", "API key missing"}
            for p in ("abuseipdb", "virustotal")
        )
        if not failed:
            if len(cache) >= CACHE_MAX:
                cache.pop(next(iter(cache)))
            cache[ip] = (now, result.copy())
    result.update({
        "event_type": "zeroescape.cti",
        "session_id": event.get("session"),
        "source": "cowrie",
        "automated": True,
        "lab_environment": True,
        "cache_hit": cached,
        "connection_timestamp": event.get("timestamp"),
        "processed_at": datetime.now(timezone.utc).isoformat(),
    })
    return result


def main():
    print("[ZEROESCAPE] CTI Monitor started", flush=True)
    with subprocess.Popen(
        ["tail", "-n", "0", "-F", COWRIE_LOG],
        stdout=subprocess.PIPE, text=True, bufsize=1,
    ) as process:
        try:
            for line in process.stdout:
                try:
                    result = process_connection(json.loads(line))
                    if result is None:
                        continue
                    with open(CTI_LOG, "a", encoding="utf-8") as output:
                        output.write(json.dumps(result) + "\n")
                    print(f"[ZEROESCAPE] Processed {result['indicator']} | "
                          f"Session: {result['session_id']} | Cache: {result['cache_hit']}",
                          flush=True)
                except (ValueError, OSError, TypeError) as error:
                    print(f"[ERROR] {type(error).__name__}", flush=True)
        finally:
            process.terminate()
    raise SystemExit("Cowrie log follower exited")


if __name__ == "__main__":
    main()
