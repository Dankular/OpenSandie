FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsmasq \
    iptables \
    iproute2 \
    net-tools \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir aiohttp redis

COPY entrypoint.sh /opt/fakenet/entrypoint.sh
COPY fakenet-server.py /opt/fakenet/fakenet-server.py
COPY dnsmasq.conf /etc/dnsmasq.d/fakenet.conf

RUN chmod +x /opt/fakenet/entrypoint.sh
RUN mkdir -p /var/log/fakenet

ENTRYPOINT ["/opt/fakenet/entrypoint.sh"]
