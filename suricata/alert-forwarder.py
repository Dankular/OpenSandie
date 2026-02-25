#!/usr/bin/env python3
"""
Suricata Alert Forwarder - Tails eve.json and publishes alerts to Redis.

Suricata writes structured JSON logs to eve.json. This script watches the file
and publishes each event to Redis pub/sub channels for real-time UI display.

Channels:
  sandbox:suricata:alert    - IDS alerts (signature matches)
  sandbox:suricata:dns      - DNS query/response logs
  sandbox:suricata:http     - HTTP request/response logs
  sandbox:suricata:tls      - TLS handshake logs
  sandbox:suricata:flow     - Network flow records
  sandbox:suricata:all      - All Suricata events
"""

import json
import os
import sys
import time

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
EVE_LOG = "/var/log/suricata/eve.json"

try:
    import redis
    r = redis.Redis.from_url(REDIS_URL)
    r.ping()
    print(f"[+] Alert forwarder connected to Redis")
except Exception as e:
    print(f"[!] Redis not available: {e}")
    r = None


def tail_file(filepath, poll_interval=0.5):
    """Generator that yields new lines appended to a file."""
    while not os.path.exists(filepath):
        time.sleep(poll_interval)

    with open(filepath, "r") as f:
        # Start at end of file
        f.seek(0, 2)
        while True:
            line = f.readline()
            if line:
                yield line.strip()
            else:
                time.sleep(poll_interval)


def main():
    print(f"[*] Watching {EVE_LOG} for Suricata events...")

    channel_map = {
        "alert": "sandbox:suricata:alert",
        "dns": "sandbox:suricata:dns",
        "http": "sandbox:suricata:http",
        "tls": "sandbox:suricata:tls",
        "flow": "sandbox:suricata:flow",
        "fileinfo": "sandbox:suricata:file",
    }

    for line in tail_file(EVE_LOG):
        try:
            event = json.loads(line)
            event_type = event.get("event_type", "unknown")
            channel = channel_map.get(event_type, "sandbox:suricata:other")
            payload = json.dumps(event)

            if r:
                r.publish(channel, payload)
                r.publish("sandbox:suricata:all", payload)

                # Store alerts persistently
                if event_type == "alert":
                    r.lpush("sandbox:suricata:alerts", payload)
                    r.ltrim("sandbox:suricata:alerts", 0, 4999)

        except json.JSONDecodeError:
            continue
        except Exception as e:
            print(f"[!] Forwarder error: {e}")
            time.sleep(1)


if __name__ == "__main__":
    main()
