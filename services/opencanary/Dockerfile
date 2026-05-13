FROM python:3.11-slim

RUN pip install --no-cache-dir opencanary

WORKDIR /opencanary

COPY opencanary.conf /etc/opencanary/opencanary.conf
COPY telemetry_forwarder.py /opencanary/telemetry_forwarder.py

RUN mkdir -p /var/log/opencanary

EXPOSE 80 21 22 25

CMD ["sh", "-c", "opencanaryd --start --uid=root --gid=root & python3 /opencanary/telemetry_forwarder.py"]
