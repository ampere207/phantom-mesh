#!/bin/bash
set -e

# Ensure we are running as the cowrie user
if [ "$(id -u)" = "0" ]; then
    echo "[entrypoint] switching to cowrie user..."
    exec gosu cowrie "$0" "$@"
fi

echo "[entrypoint] starting telemetry forwarder..."
python3 /cowrie/telemetry_forwarder.py &

echo "[entrypoint] starting cowrie..."
export COWRIE_CONFIG=/cowrie/etc/cowrie.cfg
export COWRIE_STDOUT=yes
export PYTHONPATH=/cowrie-src/src
# Run cowrie
exec python3 -m cowrie.scripts.cowrie start
