# 7. Honeypots

PhantomMesh ships three honeypot images. Each one has two halves: **the bait** (the service attackers touch) and **the reporter** (code that sends telemetry to the API). On the API side, each technology has an **adapter** that understands its log format.

---

## 7.1 Core sensors vs. runtime decoys

| | Core ("static") sensors | Runtime decoys |
|---|---|---|
| Started by | `docker compose up` | The API (operator deploy or adaptive engine) |
| IDs | Fixed UUIDs in `.env` (`COWRIE_HONEYPOT_ID`, …) | Random UUIDs |
| Registered | At API startup (`RegisterStatic`) | On deploy |
| Ports | 2222, 8181/2121, 9090 | Chosen by operator, or auto from 20000–20999 |
| Stop | `docker stop` (container kept) | Container removed |
| Delete | Refused (409) | Allowed |
| Tags | `static`, `core` | `adaptive`, `dynamic`, `trigger:…`, `attacker:…` (adaptive ones) |

All runtime containers receive these env vars from the orchestrator: `PHANTOMMESH_API_URL` (`TELEMETRY_CALLBACK_URL`, default `http://api:8080`), `PHANTOMMESH_HONEYPOT_ID`, `HONEYPOT_ID`, `PHANTOMMESH_INGEST_TOKEN`, plus adapter-specific banner variables.

## 7.2 Cowrie SSH ([services/cowrie](../services/cowrie))

- **What it is:** a medium-interaction SSH honeypot emulating Ubuntu 22.04. Logins are accepted (per its userdb), commands run against a fake filesystem, downloads are captured to a volume.
- **Image:** `python:3.11-slim`, Cowrie installed from source, runs as the `cowrie` user (the entrypoint drops root with `gosu`).
- **Config:** [cowrie.cfg](../services/cowrie/cowrie.cfg) enables JSON logging to `var/log/cowrie/cowrie.json`. Values can be overridden with `COWRIE_<SECTION>_<OPTION>` env vars, which is how hostname and SSH version are rotated.
- **Reporter:** [telemetry_forwarder.py](../services/cowrie/telemetry_forwarder.py) — started in the background by [entrypoint.sh](../services/cowrie/entrypoint.sh); tails the JSON log and ships each line.
- **Adapter:** [cowrie/adapter.go](../apps/api/honeypots/cowrie/adapter.go)

| Cowrie `eventid` | → event type | Severity | ATT&CK |
|---|---|---|---|
| `cowrie.session.connect` | connection | low | T1046 |
| `cowrie.client.version` | connection (sets client version) | info | — |
| `cowrie.login.failed` | authentication, `auth_success=false` | low | T1110 |
| `cowrie.login.success` | authentication, `auth_success=true` | high | T1078 |
| `cowrie.command.input` / `.failed` | command | per [command rules](05-intelligence.md#52-command-classification) | per rules |
| `cowrie.session.file_download` / `file_upload` | file_download | critical | T1105 |
| `cowrie.direct-tcpip.request` | custom | medium | T1090 |
| `cowrie.session.closed` | disconnection | info | — |

## 7.3 OpenCanary ([services/opencanary](../services/opencanary))

- **What it is:** a low-interaction canary (Thinkst) that imitates HTTP, FTP, SSH and SMTP and logs every touch.
- **Image:** `python:3.11-slim` + `pip install opencanary`.
- **Start-up:** `configure.py` (renders banners from env) → `opencanaryd --start` → forwarder in the foreground.
- **Config:** [opencanary.conf](../services/opencanary/opencanary.conf) logs JSON lines to `/var/log/opencanary/opencanary.log`. [configure.py](../services/opencanary/configure.py) overrides `device.node_id`, `http.banner`, `ssh.version`, `ftp.banner` from `OPENCANARY_*` env vars.
- **Reporter:** [telemetry_forwarder.py](../services/opencanary/telemetry_forwarder.py) — same design as Cowrie's; sends OpenCanary's `utc_time` as the timestamp.
- **Adapter:** [opencanary/adapter.go](../apps/api/honeypots/opencanary/adapter.go). Protocol details are read from the nested `logdata` object (`PATH`, `USERAGENT`, `USERNAME`, `PASSWORD`, `REMOTEVERSION`).

| `logtype` (OpenCanary constant) | → event type | Severity | ATT&CK |
|---|---|---|---|
| 3000 HTTP GET | http_request | low | T1592 |
| 3001 HTTP login attempt | authentication (`false`) | medium | T1110 |
| 2000 FTP login attempt | authentication (`false`) | medium | T1110 |
| 4000 / 4001 SSH connect / version | connection | low | T1046 |
| 4002 SSH login attempt | authentication (`false`) | medium | T1110 |
| 5001–5005 port scan family | port_scan | high | T1046 |
| other | custom | info | — |

*Note:* OpenCanary's port-scan module depends on host `iptables` logging and doesn't fire inside a standard container; PhantomMesh's [cross-honeypot scan correlation](05-intelligence.md#510-cross-honeypot-scan-correlation) covers that gap.

## 7.4 Fake admin / fake API ([services/deceptive](../services/deceptive))

- **What it is:** a small Go HTTP server that looks like a corporate login portal. One image, several personas via env: `SERVICE_TYPE` (`admin`, `devops`, `custom_api` — changes colors and badge), `APP_NAME`, `SERVER_BANNER` (sent as the `Server` header so it doesn't look like Go).
- **Image:** multi-stage build → static binary in `FROM scratch` (no shell, no OS). Runs with **no Linux capabilities and a read-only root filesystem**.
- **Routes:**

| Route | Behavior | Event sent |
|---|---|---|
| `/` | redirect to `/login` | `http_request` |
| `GET /login` | login page (HTML-escaped app name) | `http_request` |
| `POST /login` | captures username + password, **always** "Invalid credentials" | `login_attempt` |
| `/dashboard`, `/admin/*` | redirect to login | `http_request` |
| `/api/v1/*` | 401 JSON | `api_probe` |
| `/health` | `{"status":"ok"}` | — |

- **Reporter:** built in (`shipEvent`) — posts asynchronously so the attacker sees no delay, with 3 retries on network errors/5xx. Client IP = `RemoteAddr` with the port stripped; `X-Forwarded-For` is used only if `TRUST_PROXY=true` (otherwise attackers could forge it).
- **Adapter:** [custom/adapter.go](../apps/api/honeypots/custom/adapter.go): `http_request` → T1592 low; `login_attempt` → authentication (`false`) T1110 high; `api_probe` → http_request T1083 medium.

## 7.5 Deployable templates

From [registry.go](../apps/api/orchestrator/registry.go) — what the "Deploy Honeypot" dialog offers:

| Template | Type | Suggested port | Persona |
|---|---|---|---|
| Cowrie SSH Honeypot | cowrie | 2223 | Ubuntu SSH server |
| OpenCanary HTTP Service | opencanary | 8282 | Web/FTP/SSH canary |
| Fake Admin Panel | fake_admin | 9091 | "InternalOps Dashboard" |
| DevOps Infrastructure Profile | fake_admin | 9092 | "DevOps Central (Internal)", purple CI/CD theme |
| Enterprise SaaS Profile | custom_api | 9093 | "Enterprise SaaS Portal", API gateway theme |

Suggested ports avoid the core sensors and the API. Leaving the port blank auto-allocates one.

## 7.6 Container limits

| Type | Memory | CPU | PIDs | Extra |
|---|---|---|---|---|
| Cowrie | 512 MB | 0.5 | 256 | `no-new-privileges` |
| OpenCanary | 256 MB | 0.25 | 128 | `no-new-privileges` |
| Fake admin / API | 128 MB | 0.1 | 64 | `no-new-privileges`, `cap_drop: ALL`, read-only FS |

The same limits apply to compose sensors (in `docker-compose.yml`) and runtime decoys (from `Adapter.Resources()`).

## 7.7 Adding a new honeypot type

1. Build an image whose service logs JSON and that POSTs to `/api/v1/telemetry/ingest` with `X-PhantomMesh-Token`, `source`, `honeypot_id`, `data`.
2. Write an adapter implementing `honeypots.Adapter` (normalize, env, resources, banner rotation, health check).
3. Add a `HoneypotType` constant, register the adapter in `NewRegistry`, map its `source` in the ingester, and optionally add a template.

Nothing in the pipeline, alert engine or UI needs to change.

---

Next: [Frontend →](08-frontend.md)
