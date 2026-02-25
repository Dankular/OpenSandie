FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Install QEMU, KVM, networking tools, and Python for the agent bridge
RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-system-x86 \
    qemu-utils \
    ovmf \
    bridge-utils \
    iproute2 \
    iptables \
    net-tools \
    dnsmasq \
    tcpdump \
    socat \
    python3 \
    python3-pip \
    python3-redis \
    procps \
    jq \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create working directories
RUN mkdir -p /opt/sandbox/{images,snapshots,pcaps,samples,reports,monitor,agent}

# Copy entrypoint and helper scripts
COPY entrypoint.sh /opt/sandbox/entrypoint.sh
COPY qemu-ifup.sh /opt/sandbox/qemu-ifup.sh
COPY vm-control.sh /opt/sandbox/vm-control.sh
COPY event-bridge.py /opt/sandbox/agent/event-bridge.py

RUN chmod +x /opt/sandbox/*.sh

EXPOSE 5900

ENTRYPOINT ["/opt/sandbox/entrypoint.sh"]
