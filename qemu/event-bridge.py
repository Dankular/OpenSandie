#!/usr/bin/env python3
"""
Event Bridge - Connects the guest agent to Redis pub/sub.

The guest agent (capemon or custom monitor) sends JSON events via serial port.
This bridge reads them and publishes to Redis channels for real-time UI streaming.

Events are published to these Redis channels:
  sandbox:events:process   - Process creation/termination
  sandbox:events:network   - Network connections, DNS queries
  sandbox:events:file      - File create/modify/delete
  sandbox:events:registry  - Registry key changes
  sandbox:events:api       - API call logs
  sandbox:events:all       - All events (firehose)
"""

import json
import os
import socket
import sys
import time
import threading
from datetime import datetime, timezone

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
SERIAL_HOST = "127.0.0.1"
SERIAL_PORT = 4567
RECONNECT_DELAY = 5

# Try to import redis, fall back to file-based logging
try:
    import redis
    redis_available = True
except ImportError:
    redis_available = False
    print("[!] redis module not available, falling back to file logging")


class EventBridge:
    def __init__(self):
        self.redis_client = None
        self.event_log = "/opt/sandbox/reports/events.jsonl"
        self.running = True

        if redis_available:
            try:
                self.redis_client = redis.Redis.from_url(REDIS_URL)
                self.redis_client.ping()
                print(f"[+] Connected to Redis: {REDIS_URL}")
            except Exception as e:
                print(f"[!] Redis connection failed: {e}")
                self.redis_client = None

    def publish_event(self, event: dict):
        """Publish event to Redis and write to log file."""
        event["timestamp"] = datetime.now(timezone.utc).isoformat()

        # Determine channel based on event type
        event_type = event.get("type", "unknown")
        channels = {
            "process_create": "sandbox:events:process",
            "process_terminate": "sandbox:events:process",
            "network_connect": "sandbox:events:network",
            "dns_query": "sandbox:events:network",
            "http_request": "sandbox:events:network",
            "file_create": "sandbox:events:file",
            "file_modify": "sandbox:events:file",
            "file_delete": "sandbox:events:file",
            "registry_set": "sandbox:events:registry",
            "registry_delete": "sandbox:events:registry",
            "api_call": "sandbox:events:api",
        }
        channel = channels.get(event_type, "sandbox:events:unknown")
        payload = json.dumps(event)

        # Publish to Redis
        if self.redis_client:
            try:
                self.redis_client.publish(channel, payload)
                self.redis_client.publish("sandbox:events:all", payload)
                # Also push to a list for clients that connect late
                self.redis_client.lpush("sandbox:events:history", payload)
                self.redis_client.ltrim("sandbox:events:history", 0, 9999)
            except Exception as e:
                print(f"[!] Redis publish error: {e}")

        # Always write to file log
        try:
            with open(self.event_log, "a") as f:
                f.write(payload + "\n")
        except Exception as e:
            print(f"[!] File log error: {e}")

    def listen_serial(self):
        """Listen on serial TCP port for guest agent events."""
        while self.running:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                sock.connect((SERIAL_HOST, SERIAL_PORT))
                print(f"[+] Connected to serial port {SERIAL_HOST}:{SERIAL_PORT}")

                buffer = ""
                while self.running:
                    try:
                        data = sock.recv(4096).decode("utf-8", errors="replace")
                        if not data:
                            break
                        buffer += data

                        # Process complete JSON lines
                        while "\n" in buffer:
                            line, buffer = buffer.split("\n", 1)
                            line = line.strip()
                            if line:
                                try:
                                    event = json.loads(line)
                                    self.publish_event(event)
                                except json.JSONDecodeError:
                                    # Not JSON, publish as raw log
                                    self.publish_event({
                                        "type": "guest_log",
                                        "message": line
                                    })
                    except socket.timeout:
                        continue

            except (ConnectionRefusedError, OSError) as e:
                print(f"[*] Serial port not ready ({e}), retrying in {RECONNECT_DELAY}s...")
                time.sleep(RECONNECT_DELAY)
            except Exception as e:
                print(f"[!] Serial listener error: {e}")
                time.sleep(RECONNECT_DELAY)
            finally:
                try:
                    sock.close()
                except:
                    pass

    def run(self):
        """Main run loop."""
        print("[*] Event bridge starting...")
        serial_thread = threading.Thread(target=self.listen_serial, daemon=True)
        serial_thread.start()

        # Keep main thread alive
        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.running = False
            print("[*] Event bridge shutting down...")


if __name__ == "__main__":
    bridge = EventBridge()
    bridge.run()
