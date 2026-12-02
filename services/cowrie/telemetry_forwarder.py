#!/usr/bin/env python3
"""
PhantomMesh Cowrie Telemetry Forwarder
Tails the Cowrie JSON log and ships events to the PhantomMesh telemetry ingest endpoint.
Runs as a sidecar alongside the Cowrie process.
"""

import json
import os
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path

COWRIE_LOG = os.environ.get("COWRIE_LOG", "/cowrie/var/log/cowrie/cowrie.json")
API_URL = os.environ.get("PHANTOMMESH_API_URL", "http://api:8080")
HONEYPOT_ID = os.environ.get("PHANTOMMESH_HONEYPOT_ID", "")
INGEST_TOKEN = os.environ.get("PHANTOMMESH_INGEST_TOKEN", "")
MAX_ATTEMPTS = 4  # per event, with exponential backoff
INGEST_ENDPOINT = f"{API_URL}/api/v1/telemetry/ingest"
RETRY_DELAY = 5  # seconds between retries
POLL_INTERVAL = 0.5  # seconds between log polls


def wait_for_log(path: str, timeout: int = 60) -> None:
    """Wait for the Cowrie log file to appear."""
    deadline = time.time() + timeout
    print(f"[forwarder] waiting for log file: {path}", flush=True)
    while time.time() < deadline:
        if Path(path).exists():
            print(f"[forwarder] log file found", flush=True)
            return
        time.sleep(1)
    print(f"[forwarder] WARNING: log file not found after {timeout}s, starting anyway", flush=True)


def ship_event(raw_line: str) -> bool:
    """Parse a Cowrie JSON log line and POST it to the ingest endpoint."""
    try:
        data = json.loads(raw_line.strip())
    except json.JSONDecodeError:
        return False

    payload = {
        "source": "cowrie",
        "honeypot_id": HONEYPOT_ID,
        "timestamp": data.get("timestamp", ""),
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
                print(f"[forwarder] rejected by API: HTTP {e.code}", flush=True)
                return False
            print(f"[forwarder] ship error (attempt {attempt}): HTTP {e.code}", flush=True)
        except urllib.error.URLError as e:
            print(f"[forwarder] ship error (attempt {attempt}): {e}", flush=True)
        if attempt < MAX_ATTEMPTS:
            time.sleep(delay)
            delay *= 2
    return False


def tail_log(path: str):
    """Tail the Cowrie JSON log file and yield new lines."""
    # Wait for file to exist before opening.
    while not os.path.exists(path):
        time.sleep(POLL_INTERVAL)
        
    with open(path, "r") as f:
        f.seek(0, 2)  # seek to end
        while True:
            line = f.readline()
            if line:
                yield line
            else:
                # Check if file was truncated/rotated.
                if os.path.exists(path) and os.path.getsize(path) < f.tell():
                    f.seek(0)
                    continue
                time.sleep(POLL_INTERVAL)


def main():
    if not HONEYPOT_ID:
        print("[forwarder] WARNING: PHANTOMMESH_HONEYPOT_ID not set — events will have empty honeypot_id", flush=True)

    print(f"[forwarder] PhantomMesh Cowrie Telemetry Forwarder starting", flush=True)
    print(f"[forwarder] API endpoint: {INGEST_ENDPOINT}", flush=True)
    print(f"[forwarder] Honeypot ID: {HONEYPOT_ID or '(unset)'}", flush=True)

    wait_for_log(COWRIE_LOG)

    shipped = 0
    errors = 0

    for line in tail_log(COWRIE_LOG):
        if not line.strip():
            continue

        success = ship_event(line)
        if success:
            shipped += 1
            if shipped % 10 == 0:
                print(f"[forwarder] shipped {shipped} events ({errors} errors)", flush=True)
        else:
            errors += 1


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("[forwarder] shutting down", flush=True)
        sys.exit(0)
