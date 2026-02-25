#!/bin/bash
set -euo pipefail

echo "[*] OpenSandbox Suricata IDS starting..."

# Update rules if enabled
if [ "${SURICATA_RULE_UPDATE:-true}" = "true" ]; then
    echo "[*] Updating Suricata rules..."
    suricata-update --no-test 2>/dev/null || echo "[!] Rule update failed (may need internet), using bundled rules"
fi

# Merge any custom rules from mounted config
if [ -d /etc/suricata/custom ] && ls /etc/suricata/custom/*.rules 1>/dev/null 2>&1; then
    echo "[*] Loading custom rules..."
    cat /etc/suricata/custom/*.rules >> /var/lib/suricata/rules/suricata.rules 2>/dev/null || true
fi

# Start alert forwarder (tails eve.json and publishes to Redis)
echo "[*] Starting alert forwarder..."
python3 /opt/sandbox/alert-forwarder.py &
FORWARDER_PID=$!

# Start Suricata in AF_PACKET mode on eth0 (sandbox network interface)
# In the sandbox Docker network, eth0 sees all VM traffic on the bridge
echo "[*] Starting Suricata on eth0..."
exec suricata \
    -c /etc/suricata/suricata.yaml \
    --af-packet=eth0 \
    -l /var/log/suricata \
    -v
