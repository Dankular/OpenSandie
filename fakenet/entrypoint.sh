#!/bin/bash
set -euo pipefail

echo "[*] OpenSandbox FakeNet starting..."
echo "[*] Providing fake DNS, HTTP, HTTPS services for sandbox VM"

# Start dnsmasq (resolves ALL domains to this container's IP)
echo "[*] Starting fake DNS (dnsmasq)..."
dnsmasq --keep-in-foreground --log-facility=/var/log/fakenet/dns.log &
DNSMASQ_PID=$!

# Start fake HTTP/HTTPS server
echo "[*] Starting fake HTTP/HTTPS server..."
python3 /opt/fakenet/fakenet-server.py &
HTTP_PID=$!

echo "[+] FakeNet services running"
echo "    DNS: port 53 (resolves everything to self)"
echo "    HTTP: port 80"
echo "    HTTPS: port 443"

cleanup() {
    kill $DNSMASQ_PID $HTTP_PID 2>/dev/null || true
    echo "[*] FakeNet stopped"
}
trap cleanup SIGTERM SIGINT

wait -n
cleanup
