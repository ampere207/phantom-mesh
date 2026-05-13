FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Install OpenCanary
RUN pip install --no-cache-dir opencanary requests

WORKDIR /opencanary

# Create necessary directories
RUN mkdir -p /etc/opencanaryd /var/log/opencanary

# Copy config and telemetry script
COPY opencanary.conf /etc/opencanaryd/opencanary.conf
COPY telemetry_forwarder.py /opencanary/telemetry_forwarder.py

# Expose common ports
EXPOSE 80 21 22 25

# Start OpenCanary and Telemetry Forwarder
# Using -f to run in foreground if possible, or &
CMD ["sh", "-c", "opencanaryd --start && python3 /opencanary/telemetry_forwarder.py"]
