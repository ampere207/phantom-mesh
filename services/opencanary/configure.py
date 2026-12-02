#!/usr/bin/env python3
"""
Render the OpenCanary config from environment variables at container start.

PhantomMesh rotates a canary's banners by recreating its container with new
values for these variables, so the service presents a different identity
(web server header, SSH version, FTP greeting) after each rotation.
"""

import json
import os

CONF_PATH = os.environ.get("OPENCANARY_CONF", "/etc/opencanaryd/opencanary.conf")

# environment variable -> OpenCanary config key
OVERRIDES = {
    "OPENCANARY_NODE_ID": "device.node_id",
    "OPENCANARY_HTTP_BANNER": "http.banner",
    "OPENCANARY_SSH_VERSION": "ssh.version",
    "OPENCANARY_FTP_BANNER": "ftp.banner",
}


def main() -> None:
    with open(CONF_PATH, "r", encoding="utf-8") as f:
        conf = json.load(f)

    applied = []
    for env_key, conf_key in OVERRIDES.items():
        value = os.environ.get(env_key, "").strip()
        if value:
            conf[conf_key] = value
            applied.append(f"{conf_key}={value}")

    with open(CONF_PATH, "w", encoding="utf-8") as f:
        json.dump(conf, f, indent=2)

    print(f"[configure] opencanary config rendered ({', '.join(applied) or 'defaults'})", flush=True)


if __name__ == "__main__":
    main()
