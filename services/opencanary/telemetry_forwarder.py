#!/usr/bin/env python3
"""
PhantomMesh OpenCanary Telemetry Forwarder
Tails the OpenCanary log and ships events to the PhantomMesh ingest endpoint.
"""

import json
import os
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path

LOG_PATH = os.environ.get("OPENCANARY_LOG", "/var/log/opencanary/opencanary.log")
API_URL = os.environ.get("PHANTOMMESH_API_URL", "http://api:8080")
HONEYPOT_ID = os.environ.get("PHANTOMMESH_HONEYPOT_ID", "")
INGEST_TOKEN = os.environ.get("PHANTOMMESH_INGEST_TOKEN", "")
MAX_ATTEMPTS = 4  # per event, with exponential backoff
INGEST_ENDPOINT = f"{API_URL}/api/v1/telemetry/ingest"
POLL_INTERVAL = 0.5


def ship_event(raw_line: str) -> bool:
    try:
        data = json.loads(raw_line.strip())
    except json.JSONDecodeError:
        return False

    payload = {
        "source": "opencanary",
        "honeypot_id": HONEYPOT_ID,
        "timestamp": data.get("utc_time", ""),
        "data": data,
        "raw": raw_line.strip(),
    }

    body = json.dumps(payload).encode("utf-8")
    return post_with_retry(body)


def post_with_retry(body: bytes) -> bool:
    """POST to the ingest endpoint, retrying transient failures (API restarting,
    network blips) so events are not silently dropped. 4xx responses are not retried."""
    delay = 1.0
    for attempt in range(1, MAX_ATTEMPTS + 1):
        req = urllib.request.Request(
            INGEST_ENDPOINT,
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-PhantomMesh-Token": INGEST_TOKEN,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status in (200, 201)
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500:
                print(f"[opencanary-forwarder] rejected by API: HTTP {e.code}", flush=True)
                return False
            print(f"[opencanary-forwarder] ship error (attempt {attempt}): HTTP {e.code}", flush=True)
        except urllib.error.URLError as e:
            print(f"[opencanary-forwarder] ship error (attempt {attempt}): {e}", flush=True)
        if attempt < MAX_ATTEMPTS:
            time.sleep(delay)
            delay *= 2
    return False


def wait_for_log(path: str, timeout: int = 90) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if Path(path).exists():
            return
        time.sleep(2)


def tail_log(path: str):
    """Tail the OpenCanary log file and yield new lines."""
    # Wait for file to exist before opening.
    while not os.path.exists(path):
        time.sleep(POLL_INTERVAL)

    with open(path, "r") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if line:
                yield line
            else:
                # Check for rotation
                if os.path.exists(path) and os.path.getsize(path) < f.tell():
                    f.seek(0)
                    continue
                time.sleep(POLL_INTERVAL)


def main():
    print(f"[opencanary-forwarder] starting, endpoint={INGEST_ENDPOINT}", flush=True)
    wait_for_log(LOG_PATH)
    for line in tail_log(LOG_PATH):
        if line.strip():
            ship_event(line)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
