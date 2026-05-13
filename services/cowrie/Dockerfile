FROM python:3.11-slim

RUN pip install --no-cache-dir cowrie

WORKDIR /cowrie

COPY cowrie.cfg /cowrie/etc/cowrie.cfg

# Telemetry forwarder script.
COPY telemetry_forwarder.py /cowrie/telemetry_forwarder.py

EXPOSE 2222

CMD ["sh", "-c", "cowrie start -n & python3 /cowrie/telemetry_forwarder.py"]
