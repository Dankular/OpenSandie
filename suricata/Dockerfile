FROM jasonish/suricata:7.0

# Install Python for the alert forwarder
RUN apk add --no-cache python3 py3-pip py3-redis

# Create directories
RUN mkdir -p /opt/sandbox/pcaps /var/log/suricata/eve

# Copy custom config and alert forwarder
COPY entrypoint.sh /opt/sandbox/entrypoint.sh
COPY alert-forwarder.py /opt/sandbox/alert-forwarder.py

RUN chmod +x /opt/sandbox/entrypoint.sh

ENTRYPOINT ["/opt/sandbox/entrypoint.sh"]
