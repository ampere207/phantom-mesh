FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    libssl-dev \
    libffi-dev \
    build-essential \
    libpython3-dev \
    python3-minimal \
    authbind \
    gosu \
    && rm -rf /var/lib/apt/lists/*

# Create cowrie user
RUN groupadd -r cowrie && useradd -r -g cowrie -d /cowrie -m cowrie

# Install Cowrie from source
RUN git clone --depth 1 https://github.com/cowrie/cowrie.git /cowrie-src && \
    pip install --no-cache-dir /cowrie-src requests && \
    python3 -c 'from twisted.plugin import IPlugin, getPlugins; list(getPlugins(IPlugin))'

ENV PYTHONPATH=/cowrie-src/src
WORKDIR /cowrie

# Setup directory structure
RUN mkdir -p /cowrie/var/log/cowrie /cowrie/etc /cowrie/var/lib/cowrie/downloads /cowrie/var/lib/cowrie/tty /cowrie/var/run /cowrie/honeyfs /cowrie/txtcmds

# Populate honeyfs from source
RUN cp -r /cowrie-src/honeyfs/* /cowrie/honeyfs/

# Copy config and scripts
COPY cowrie.cfg /cowrie/etc/cowrie.cfg
RUN ln -sf /cowrie/etc/cowrie.cfg /cowrie-src/etc/cowrie.cfg
COPY telemetry_forwarder.py /cowrie/telemetry_forwarder.py
COPY entrypoint.sh /cowrie/entrypoint.sh

# Set permissions
RUN chown -R cowrie:cowrie /cowrie /cowrie-src && chmod +x /cowrie/entrypoint.sh

EXPOSE 2222

ENTRYPOINT ["/cowrie/entrypoint.sh"]
