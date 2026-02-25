#!/bin/bash
# ============================================================
# VM Control Script - manages QEMU via QMP and Monitor sockets
# Usage: vm-control.sh <command> [args]
# Commands: status, snapshot, restore, shutdown, reset, pause, resume, screendump
# ============================================================

QMP_SOCK="/opt/sandbox/monitor/qemu-qmp.sock"
MON_SOCK="/opt/sandbox/monitor/qemu-monitor.sock"

qmp_cmd() {
    local cmd="$1"
    (
        echo '{"execute":"qmp_capabilities"}'
        sleep 0.2
        echo "$cmd"
    ) | socat - UNIX-CONNECT:"$QMP_SOCK" 2>/dev/null | tail -1
}

mon_cmd() {
    echo "$1" | socat - UNIX-CONNECT:"$MON_SOCK" 2>/dev/null
}

case "${1:-help}" in
    status)
        qmp_cmd '{"execute":"query-status"}'
        ;;
    snapshot)
        NAME="${2:-clean}"
        mon_cmd "savevm $NAME"
        echo "Snapshot '$NAME' saved"
        ;;
    restore)
        NAME="${2:-clean}"
        mon_cmd "loadvm $NAME"
        echo "Restored to snapshot '$NAME'"
        ;;
    shutdown)
        qmp_cmd '{"execute":"system_powerdown"}'
        echo "ACPI shutdown sent"
        ;;
    reset)
        qmp_cmd '{"execute":"system_reset"}'
        echo "VM reset"
        ;;
    pause)
        qmp_cmd '{"execute":"stop"}'
        echo "VM paused"
        ;;
    resume)
        qmp_cmd '{"execute":"cont"}'
        echo "VM resumed"
        ;;
    screendump)
        OUTFILE="${2:-/opt/sandbox/reports/screenshot.ppm}"
        mon_cmd "screendump $OUTFILE"
        echo "Screenshot saved: $OUTFILE"
        ;;
    inject-sample)
        # Copy file into guest via QEMU guest agent or network
        SAMPLE="$2"
        if [ -z "$SAMPLE" ]; then
            echo "Usage: vm-control.sh inject-sample <filepath>"
            exit 1
        fi
        echo "Sample injection requires guest agent - use API instead"
        ;;
    *)
        echo "Usage: vm-control.sh {status|snapshot|restore|shutdown|reset|pause|resume|screendump|inject-sample}"
        exit 1
        ;;
esac
