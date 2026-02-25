#!/bin/bash
set -euo pipefail

# ============================================================
# OpenSandbox QEMU Entrypoint
# Boots a guest VM with:
#   - Copy-on-write overlay (preserves base image)
#   - KVM acceleration
#   - VNC display for browser access
#   - Tap networking on internal bridge (for suricata capture)
#   - QEMU Monitor Protocol socket (for API control)
#   - PCAP capture on the bridge
#   - Anti-VM detection patches (optional)
#   - Memory dump support via QMP
# ============================================================

echo "[*] OpenSandbox QEMU starting..."

# --- Configuration ---
RAM="${VM_RAM:-4096}"
CPUS="${VM_CPUS:-2}"
DISK_IMAGE="${VM_DISK_IMAGE:-windows10.qcow2}"
VNC_DISP="${VNC_DISPLAY:-0}"
VNC_PASS="${VNC_PASSWORD:-sandbox}"
BRIDGE="br-sandbox"
TAP="tap0"
BASE_IMAGE="/opt/sandbox/images/${DISK_IMAGE}"
OVERLAY="/opt/sandbox/snapshots/session-overlay.qcow2"
MONITOR_SOCK="/opt/sandbox/monitor/qemu-monitor.sock"
QMP_SOCK="/opt/sandbox/monitor/qemu-qmp.sock"
PCAP_FILE="/opt/sandbox/pcaps/session-$(date +%Y%m%d_%H%M%S).pcap"

# Anti-VM detection settings
ANTI_VM="${ANTI_VM_ENABLED:-false}"
SMBIOS_MFR="${SMBIOS_MANUFACTURER:-Dell Inc.}"
SMBIOS_PROD="${SMBIOS_PRODUCT:-OptiPlex 7080}"
DISK_SER="${DISK_SERIAL:-WD-WMATV5432109}"

# --- Verify base image exists ---
if [ ! -f "$BASE_IMAGE" ]; then
    echo "[!] ERROR: Base disk image not found: $BASE_IMAGE"
    echo "[!] Place your .qcow2 file in ./data/images/${DISK_IMAGE}"
    echo "[!] Waiting for image to appear..."
    while [ ! -f "$BASE_IMAGE" ]; do
        sleep 5
    done
    echo "[+] Image found, continuing..."
fi

# --- Create copy-on-write overlay (keeps base image clean) ---
echo "[*] Creating CoW overlay from base image..."
rm -f "$OVERLAY"
qemu-img create -f qcow2 -b "$BASE_IMAGE" -F qcow2 "$OVERLAY"

# --- Set up internal bridge for VM traffic ---
echo "[*] Setting up sandbox bridge: $BRIDGE"
ip link add name "$BRIDGE" type bridge 2>/dev/null || true
ip addr add "${SANDBOX_GATEWAY}/24" dev "$BRIDGE" 2>/dev/null || true
ip link set "$BRIDGE" up

# --- Create TAP interface for QEMU ---
echo "[*] Creating TAP interface: $TAP"
ip tuntap add dev "$TAP" mode tap 2>/dev/null || true
ip link set "$TAP" master "$BRIDGE"
ip link set "$TAP" up

# --- Enable IP forwarding and NAT for management traffic ---
echo 1 > /proc/sys/net/ipv4/ip_forward

# Route VM traffic to fakenet container (fake internet services)
# The sandbox network is internal-only, fakenet provides responses
iptables -t nat -A POSTROUTING -s "${VM_IP}/32" -o eth0 -j MASQUERADE 2>/dev/null || true

# DNS redirect: force all VM DNS to go to fakenet
iptables -t nat -A PREROUTING -i "$BRIDGE" -p udp --dport 53 \
    -j DNAT --to-destination "${FAKENET_IP}:53" 2>/dev/null || true
iptables -t nat -A PREROUTING -i "$BRIDGE" -p tcp --dport 53 \
    -j DNAT --to-destination "${FAKENET_IP}:53" 2>/dev/null || true

# --- Create directories for drops and memdumps ---
mkdir -p /opt/sandbox/drops /opt/sandbox/memdumps

# --- Start PCAP capture on bridge ---
echo "[*] Starting packet capture: $PCAP_FILE"
tcpdump -i "$BRIDGE" -w "$PCAP_FILE" -U -n not arp &
TCPDUMP_PID=$!

# --- Start event bridge (forwards guest agent data to Redis) ---
if [ -n "${REDIS_URL:-}" ]; then
    echo "[*] Starting event bridge to Redis..."
    python3 /opt/sandbox/agent/event-bridge.py &
    EVENT_BRIDGE_PID=$!
fi

# --- Set VNC password file ---
VNC_PASSWD_ARG=""
if [ -n "$VNC_PASS" ]; then
    VNC_PASSWD_ARG=",password=on"
fi

# --- Build QEMU command ---
echo "[*] Launching QEMU VM..."
echo "    RAM: ${RAM}M | CPUs: ${CPUS} | Image: ${DISK_IMAGE}"
echo "    VNC: :${VNC_DISP} | Bridge: ${BRIDGE}"
echo "    Anti-VM: ${ANTI_VM}"

QEMU_CMD=(
    qemu-system-x86_64
    -enable-kvm

    # --- CPU & Memory ---
    -m "${RAM}"
    -smp "${CPUS},sockets=1,cores=${CPUS},threads=1"
    -cpu host,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time

    # --- Machine type (Q35 chipset, more realistic) ---
    -machine q35,accel=kvm,usb=on

    # --- UEFI firmware ---
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd

    # --- Disk ---
    -drive file="${OVERLAY}",format=qcow2,if=virtio,cache=writeback,discard=unmap,serial="${DISK_SER}"

    # --- Network (TAP on bridge) ---
    -netdev tap,id=net0,ifname="${TAP}",script=no,downscript=no
    -device virtio-net-pci,netdev=net0,mac=52:54:00:AB:CD:01

    # --- VNC display ---
    -vnc ":${VNC_DISP}${VNC_PASSWD_ARG}"

    # --- USB tablet for absolute mouse positioning (important for VNC) ---
    -device usb-tablet

    # --- QMP socket for programmatic control ---
    -qmp unix:"${QMP_SOCK}",server,nowait

    # --- Monitor socket for human-readable control ---
    -monitor unix:"${MONITOR_SOCK}",server,nowait

    # --- Serial console for agent communication ---
    -serial tcp:127.0.0.1:4567,server,nowait

    # --- RTC ---
    -rtc base=localtime,clock=host

    # --- Display ---
    -vga qxl
    -global qxl-vga.ram_size=67108864
    -global qxl-vga.vram_size=67108864

    # --- Misc ---
    -boot order=c
    -no-shutdown
    -name "sandbox-guest"
)

# --- Anti-VM Detection Patches ---
if [ "$ANTI_VM" = "true" ]; then
    echo "[*] Applying anti-VM detection patches..."

    # SMBIOS spoofing - hide QEMU/KVM identity
    QEMU_CMD+=(
        -smbios "type=0,vendor=American Megatrends Inc.,version=5.17,date=03/12/2023"
        -smbios "type=1,manufacturer=${SMBIOS_MFR},product=${SMBIOS_PROD},version=1.0,serial=DELLSERIAL$(date +%s | tail -c 6),uuid=$(cat /proc/sys/kernel/random/uuid)"
        -smbios "type=2,manufacturer=${SMBIOS_MFR},product=${SMBIOS_PROD},version=1.0"
        -smbios "type=3,manufacturer=${SMBIOS_MFR},type=3"
    )

    # Override CPU model to hide hypervisor flag
    # Replace the -cpu line by removing hv_* flags
    QEMU_CMD=("${QEMU_CMD[@]/-cpu host,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time/-cpu host,kvm=off,hypervisor=off}")

    echo "[+] SMBIOS: manufacturer=${SMBIOS_MFR}, product=${SMBIOS_PROD}"
    echo "[+] CPUID: hypervisor flag hidden"
    echo "[+] Disk serial: ${DISK_SER}"
fi

# --- Set VNC password via monitor after boot ---
(
    sleep 3
    if [ -n "$VNC_PASS" ]; then
        echo "set_password vnc ${VNC_PASS}" | socat - UNIX-CONNECT:"${MONITOR_SOCK}" 2>/dev/null || true
    fi
) &

# --- QMP listener for memory dumps ---
(
    sleep 5
    echo "[*] QMP memory dump handler ready"
    # Listen for memdump commands via Redis
    while true; do
        if [ -S "${QMP_SOCK}" ]; then
            # Check for pending dump requests via a simple file-based queue
            if [ -f "/tmp/memdump-request" ]; then
                DUMP_PATH=$(cat /tmp/memdump-request)
                echo "[*] Initiating memory dump to ${DUMP_PATH}..."
                # QMP: dump-guest-memory
                echo '{"execute":"qmp_capabilities"}' | socat - UNIX-CONNECT:"${QMP_SOCK}" 2>/dev/null || true
                echo "{\"execute\":\"dump-guest-memory\",\"arguments\":{\"paging\":false,\"protocol\":\"file:${DUMP_PATH}\"}}" | socat - UNIX-CONNECT:"${QMP_SOCK}" 2>/dev/null || true
                rm -f /tmp/memdump-request
                echo "[+] Memory dump complete: ${DUMP_PATH}"
            fi
        fi
        sleep 2
    done
) &

# --- Launch QEMU ---
"${QEMU_CMD[@]}" &
QEMU_PID=$!

echo "[+] QEMU started (PID: $QEMU_PID)"
echo "[+] VNC available on port $((5900 + VNC_DISP))"
echo "[+] QMP socket: ${QMP_SOCK}"
echo "[+] Monitor socket: ${MONITOR_SOCK}"

# --- Graceful shutdown handler ---
cleanup() {
    echo "[*] Shutting down sandbox..."

    # Try ACPI shutdown first
    echo '{"execute":"qmp_capabilities"}' | socat - UNIX-CONNECT:"${QMP_SOCK}" 2>/dev/null || true
    echo '{"execute":"system_powerdown"}' | socat - UNIX-CONNECT:"${QMP_SOCK}" 2>/dev/null || true
    sleep 5

    # Force kill if still running
    kill -TERM "$QEMU_PID" 2>/dev/null || true
    kill -TERM "$TCPDUMP_PID" 2>/dev/null || true
    kill -TERM "${EVENT_BRIDGE_PID:-}" 2>/dev/null || true

    wait "$QEMU_PID" 2>/dev/null || true
    echo "[+] Sandbox stopped."
}

trap cleanup SIGTERM SIGINT

# --- Wait for QEMU to exit ---
wait "$QEMU_PID"
cleanup
