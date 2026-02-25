#!/bin/bash
# Called by QEMU when tap interface comes up
# (Not used with script=no, but kept for manual use)
BRIDGE="br-sandbox"
ip link set "$1" master "$BRIDGE"
ip link set "$1" up
