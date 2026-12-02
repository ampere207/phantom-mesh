<div align="center">

# 👻 PhantomMesh

### Adaptive Cyber Deception Platform

**Deploy decoys. Watch attackers walk in. Let the mesh change around them.**

PhantomMesh spins up honeypots as isolated containers, sends every keystroke, login attempt and probe through one telemetry pipeline, fingerprints the attacker behind it, and redeploys decoys while the attack is still going.

<br/>

![Go](https://img.shields.io/badge/Go-1.25-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![Fiber](https://img.shields.io/badge/Fiber-v2-00ACD7?style=for-the-badge&logo=go&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-16-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![Tailwind](https://img.shields.io/badge/Tailwind-4-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white)
<br/>
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![Neo4j](https://img.shields.io/badge/Neo4j-5-4581C3?style=for-the-badge&logo=neo4j&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-7-DC382D?style=for-the-badge&logo=redis&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-C8102E?style=for-the-badge)

<br/>

[Features](#-features) •
[Architecture](#-architecture) •
[Quick Start](#-quick-start) •
[Deception Catalog](#-deception-catalog) •
[API](#-api-reference) •
[Security](#-security-model) •
[Docs](#-documentation) •
[Roadmap](#-roadmap)

</div>

---

> 📚 **New here?** The [complete guide in `docs/`](docs/README.md) explains the whole project — concepts, architecture, every component, data model, security and interview prep — in reading order.

## 🎯 Why PhantomMesh?

Traditional honeypots are **static**. Once deployed they never change, so attackers learn to spot them. PhantomMesh treats deception as **infrastructure that reacts to the attacker**:

| | Static honeypots | **PhantomMesh** |
|---|---|---|
| Deployment | Manual, one-off | API-driven, container-orchestrated |
| Telemetry | Per-tool log formats | One normalized schema across every sensor |
| Attacker view | Fixed attack surface | Changes in real time as the attacker acts |
| Intelligence | Raw logs | Fingerprints, threat scores, ATT&CK mapping, graph relationships |
| Visibility | `tail -f` | Live topology map, session replay and alert feed |

---

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 🕸️ Deception Orchestration
- One-call deployment of **Cowrie SSH**, **OpenCanary** and **custom deceptive web apps** via the Docker SDK
- Every decoy runs in its **own container** with CPU and memory limits
- Separate **deception network** and **internal network**
- A **lifecycle monitor** reconciles container state in the background
- Ready-made **meta-templates** (DevOps stack, Enterprise SaaS)

</td>
<td width="50%" valign="top">

### 📡 Unified Telemetry Pipeline
- Pluggable **adapters** turn each honeypot's native events into one schema
- Every event is written to Postgres, recorded in Neo4j and published on Redis Pub/Sub
- Events are grouped into **sessions**, with each attacker IP + honeypot pair tracked in Redis
- Live delivery to the browser over **WebSocket** (`/ws/live`) and **SSE**

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🧬 Attacker Intelligence
- **SHA-256 behavioral fingerprint** from client banner, user agent, command sequence and HTTP paths, so one tool is recognized across IPs
- **Sophistication classifier**: `automated_scanner` · `brute_forcer` · `interactive_human` · `persistent_threat`
- **Threat score** from 0 to 100, plus per-command ATT&CK classification (persistence, credential access, droppers, miners…)
- **AI narratives** from Gemini (throttled, prompt-injection-aware), with a heuristic fallback
- Optional **GeoIP / ASN** enrichment and **STIX 2.1** export

</td>
<td width="50%" valign="top">

### ⚡ Adaptive Deception Engine
- **Port scan** (from a sensor, or correlated across honeypots) → deploys extra OpenCanary and fake-admin decoys
- **Successful login** → exposes a fake "internal-ops" admin portal
- **Critical event** (malware download, download-and-execute) → **rotates the honeypot's banners** (hostname, SSH version, HTTP server, product name) once the attacker disconnects
- Per-attacker cooldowns, a cap on live decoys, and automatic decoy expiry keep the mesh bounded

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🚨 Alerts & Graph
- **Alert engine**: successful logins, malware downloads, critical commands, persistence, credential access, brute force, port scans, high-risk attackers, known-actor fingerprints, with de-duplication
- Alerts stream live and can go to a **Slack-compatible webhook**
- **Neo4j** links attackers, sessions, fingerprints and honeypots for attack paths and actor clustering

</td>
<td width="50%" valign="top">

### 🖥️ Operator Console
- **React Flow** topology: Internet → Attackers → Honeypots
- **xterm.js** terminal that replays attacker sessions
- Pages for Dashboard, Honeypots, Sessions, Topology, Intelligence and Alerts
- **Operator login** (JWT); one-click banner rotation and STIX export

</td>
</tr>
</table>

---

## 🧭 Architecture

```mermaid
flowchart LR
    subgraph INTERNET["🌐 Internet"]
        A1(("Attacker"))
    end

    subgraph DECEPTION["🕸️ phantommesh_deception network"]
        C["🐚 Cowrie<br/>SSH :2222"]
        O["🐤 OpenCanary<br/>HTTP :8181 · FTP :2121"]
        F["🔐 Fake Admin<br/>HTTP :9090"]
        D["✨ Dynamic decoys<br/>(spawned at runtime)"]
    end

    subgraph CORE["🧠 phantommesh_internal network"]
        API["⚙️ PhantomMesh API<br/>Go · Fiber"]
        PG[("🐘 PostgreSQL<br/>metadata · events")]
        NEO[("🕸️ Neo4j<br/>behavior graph")]
        RD[("⚡ Redis<br/>sessions · pub/sub")]
        WEB["🖥️ Web Console<br/>Next.js"]
    end

    A1 --> C & O & F & D
    C & O & F & D -- "telemetry forwarders<br/>(ingest token)" --> API
    API --> PG & NEO & RD
    RD -- "live feed" --> API
    API -- "WebSocket / REST" --> WEB
    API -. "Docker SDK via socket proxy<br/>deploy · rotate · expire" .-> DECEPTION
```

### 🔄 The life of an attacker event

```mermaid
sequenceDiagram
    autonumber
    participant X as 🕵️ Attacker
    participant H as 🍯 Honeypot
    participant P as ⚙️ Pipeline
    participant S as 💾 Stores
    participant I as 🧬 Intelligence
    participant AE as ⚡ Adaptive Engine
    participant UI as 🖥️ Console

    X->>H: ssh root@target / GET /admin / nmap
    H->>P: POST /api/v1/telemetry/ingest
    P->>P: Adapter normalizes + maps MITRE ATT&CK
    P->>S: Resolve session (Redis) · persist event (Postgres)
    P->>S: Record interaction (Neo4j)
    P-->>UI: Publish to Redis → WebSocket push
    P->>I: Fingerprint · classify · score · summarize (Gemini)
    I->>P: Alert rules → alerts + webhook
    I->>AE: Enriched session + event
    AE->>H: Deploy decoys / expose fake infrastructure
    AE-->>UI: Topology updates live
```

---

## 🚀 Quick Start

### Prerequisites

- 🐳 **Docker** and **Docker Compose**
- 🐹 **Go 1.25+** (local backend development only)
- 🟢 **Node.js 20+** (local frontend development only)

### 1. Configure secrets

```bash
./scripts/setup_dev.sh
```

This creates `.env` from [`.env.example`](.env.example) with random `JWT_SECRET`, `INGEST_TOKEN` and `ADMIN_PASSWORD`, and prints the operator login. Without it, development defaults are used (`admin` / `phantommesh`).

### 2. Launch the whole mesh

```bash
git clone https://github.com/ampere207/phantom-mesh.git
```

```bash
cd phantom-mesh && docker compose up -d --build
```

### 3. Open the console and sign in

| Service | URL | Notes |
|---|---|---|
| 🖥️ **Web Console** | http://localhost:3000 | Operator UI (sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD`) |
| ⚙️ **API** | http://localhost:8080 | REST + WebSocket (`/health` for liveness) |
| 🕸️ **Neo4j Browser** | http://localhost:7474 | `neo4j` / `NEO4J_PASSWORD` (bound to 127.0.0.1) |

### 4. Attack yourself 😈

```bash
ssh root@localhost -p 2222
```

```bash
curl http://localhost:9090/admin/
```

```bash
nmap -p 2121,8181,9090 localhost
```

Then watch sessions, alerts, fingerprints and new decoys appear in the console.

---

## 🛠️ Local Development

The setup script tidies Go modules, installs frontend dependencies and creates the deception network:

```bash
./scripts/setup_dev.sh
```

Start only the data layer in Docker, then run the apps natively (the local API talks to Docker through your own socket):

```bash
docker compose up -d postgres redis neo4j
```

```bash
cd apps/api && go run main.go
```

```bash
cd apps/web && npm run dev
```

### ⚙️ Configuration

The API reads environment variables (and `.env`). The full list with comments is in [`.env.example`](.env.example); the important ones:

| Variable | Default | Purpose |
|---|---|---|
| `ENVIRONMENT` | `development` | In `production` the API **refuses to start** with default secrets |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / `phantommesh` | Operator login |
| `JWT_SECRET` · `JWT_TTL` | dev value · `12h` | Signs operator tokens |
| `INGEST_TOKEN` | dev value | Shared secret honeypots present when posting telemetry |
| `CORS_ORIGINS` | `http://localhost:3000,…` | Browser origins allowed to call the API |
| `POSTGRES_*` · `NEO4J_*` · `REDIS_ADDR` / `REDIS_PASSWORD` | local values | Data stores |
| `DOCKER_HOST` | `tcp://docker-proxy:2375` in Compose | Orchestration target (via socket proxy) |
| `COWRIE_HONEYPOT_ID` · `OPENCANARY_HONEYPOT_ID` · `FAKE_ADMIN_HONEYPOT_ID` | fixed UUIDs | Compose-managed sensors registered at startup |
| `GEMINI_API_KEY` · `GEMINI_MODEL` | *(empty)* · `gemini-2.5-flash` | AI session narratives |
| `GEOIP_ENABLED` | `false` | GeoIP/ASN lookups (sends attacker IPs to ip-api.com) |
| `ALERT_WEBHOOK_URL` · `ALERT_WEBHOOK_MIN_SEVERITY` | *(empty)* · `high` | Alert notifications |
| `ADAPTIVE_ENABLED` · `ADAPTIVE_MAX_DECOYS` · `ADAPTIVE_DECOY_TTL` | `true` · `6` · `2h` | Adaptive engine limits |
| `SESSION_IDLE_TIMEOUT` | `30m` | Idle sessions are closed automatically |

Schema changes are applied automatically at API startup ([`migrate.go`](apps/api/repositories/migrate.go)), so existing databases upgrade in place.

---

## 🍯 Deception Catalog

| Template | Engine | Exposed port | Captures |
|---|---|---|---|
| `cowrie-ssh` | 🐚 Cowrie | `2222` (core) · `2223` suggested | Credentials, shell commands, file downloads |
| `opencanary-http` | 🐤 OpenCanary | `8181`/`2121` (core) · `8282` suggested | Web/FTP/SSH probes, logins |
| `fake-admin-panel` | 🔐 Custom Go | `9090` (core) · `9091` suggested | Admin logins, `/admin/` and `/api/v1/` probing |
| `devops-stack` | 🧰 Meta-template | `9092` suggested | Jenkins/Grafana-style internal tool enumeration |
| `enterprise-saas` | ☁️ Meta-template | `9093` suggested | Deceptive API gateways and auth portals |

Leave the port empty when deploying and the API picks a free one from `20000–20999`, checking both its own records and every port Docker has published.

> 🔒 **Containment:** every decoy has memory, CPU and PID limits (Cowrie 512 MB / 0.5 CPU, OpenCanary 256 MB / 0.25 CPU, Fake Admin 128 MB / 0.1 CPU), runs with `no-new-privileges`, and the fake admin runs with **no capabilities on a read-only filesystem**. Honeypots sit only on `phantommesh_deception` and cannot reach the databases.

---

## 🎯 MITRE ATT&CK Mapping

The adapters tag events with ATT&CK tactics and techniques as they are normalized:

| Observed behavior | Tactic | Technique |
|---|---|---|
| SSH connection / port scan | Reconnaissance | [`T1046`](https://attack.mitre.org/techniques/T1046/) Network Service Discovery |
| Successful SSH login | Initial Access | [`T1078`](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| Shell command input | Execution | [`T1059`](https://attack.mitre.org/techniques/T1059/) Command & Scripting Interpreter |
| `curl … \| sh`, `wget && chmod +x` | Execution (critical) | [`T1059.004`](https://attack.mitre.org/techniques/T1059/004/) Unix Shell |
| `authorized_keys`, `crontab`, `useradd` | Persistence | [`T1098.004`](https://attack.mitre.org/techniques/T1098/004/) · [`T1053.003`](https://attack.mitre.org/techniques/T1053/003/) · [`T1136.001`](https://attack.mitre.org/techniques/T1136/001/) |
| `/etc/shadow`, SSH keys | Credential Access | [`T1003.008`](https://attack.mitre.org/techniques/T1003/008/) |
| `uname`, `whoami`, `ifconfig`, `ps` | Discovery | [`T1082`](https://attack.mitre.org/techniques/T1082/) · [`T1033`](https://attack.mitre.org/techniques/T1033/) · [`T1016`](https://attack.mitre.org/techniques/T1016/) · [`T1057`](https://attack.mitre.org/techniques/T1057/) |
| Miner binaries / stratum URLs | Impact | [`T1496`](https://attack.mitre.org/techniques/T1496/) Resource Hijacking |
| File download | Command and Control | [`T1105`](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer |
| Web reconnaissance | Reconnaissance | [`T1592`](https://attack.mitre.org/techniques/T1592/) Gather Victim Host Info |
| Failed / rejected logins | Credential Access | [`T1110`](https://attack.mitre.org/techniques/T1110/) Brute Force |
| Path / file probing | Discovery | [`T1083`](https://attack.mitre.org/techniques/T1083/) File & Directory Discovery |

---

## 📡 API Reference

Base URL: `http://localhost:8080/api/v1`. Every endpoint except `/health`, `/auth/login` and `/telemetry/ingest` needs `Authorization: Bearer <token>`.

<details>
<summary><b>🔑 Authentication</b></summary>

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/auth/login` | `{username, password}` → `{token, expires_at}` (rate limited) |
| `GET` | `/auth/me` | Current operator |

```bash
TOKEN=$(curl -s -XPOST localhost:8080/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"phantommesh"}' | jq -r .token)
```

</details>

<details>
<summary><b>🍯 Honeypots and templates</b></summary>

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/templates` | List deception templates |
| `GET` | `/honeypots` | List deployed honeypots |
| `POST` | `/honeypots` | Deploy a honeypot (`external_port: 0` = auto) |
| `GET` | `/honeypots/:id` | Get honeypot details |
| `GET` | `/honeypots/:id/status` | Live container status |
| `GET` | `/honeypots/:id/sessions` | Sessions against this honeypot |
| `POST` | `/honeypots/:id/stop` | Stop container |
| `POST` | `/honeypots/:id/restart` | Restart container (keeps the honeypot ID and history) |
| `POST` | `/honeypots/:id/rotate` | Rotate banners (new hostname / version identity) |
| `DELETE` | `/honeypots/:id` | Tear down (compose-managed sensors are protected) |

</details>

<details>
<summary><b>🕵️ Sessions</b></summary>

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/sessions` | Active sessions (`?status=all` for history) |
| `GET` | `/sessions/:id` | Session details, fingerprint and score |
| `GET` | `/sessions/:id/events` | Full event timeline (for replay) |
| `GET` | `/sessions/:id/path` | Attack path from the Neo4j graph |
| `POST` | `/sessions/:id/close` | Close a session |

</details>

<details>
<summary><b>🚨 Alerts and intelligence</b></summary>

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/alerts?status=open\|resolved\|all` | Alerts, newest first |
| `POST` | `/alerts/:id/resolve` | Resolve an alert |
| `GET` | `/intelligence/summary` | Sophistication, techniques, top attackers, clusters, credentials, commands |
| `GET` | `/intelligence/attackers/:ip` | Sessions plus graph relations (shared targets, shared fingerprint) |
| `GET` | `/intelligence/export/stix` | STIX 2.1 bundle (indicators, attack patterns, relationships) |

</details>

<details>
<summary><b>📡 Telemetry, topology and live feed</b></summary>

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/telemetry/ingest` | Ingest a raw honeypot event (header `X-PhantomMesh-Token: $INGEST_TOKEN`) |
| `GET` | `/telemetry/events` | Recent normalized events |
| `GET` | `/telemetry/stream?token=…` | Server-Sent Events stream of live events |
| `GET` | `/topology` | Mesh graph for the topology view |
| `WS` | `/ws/live?token=…` *(root path)* | Real-time event feed |

**Ingest envelope:**

```json
{
  "source": "cowrie",
  "honeypot_id": "497f6eca-6276-4993-bfeb-53cbbbba6f08",
  "timestamp": "2026-12-02T10:15:00Z",
  "data": { "eventid": "cowrie.command.input", "src_ip": "203.0.113.7", "input": "uname -a" },
  "raw": "..."
}
```

</details>

---

## 📂 Project Structure

```text
phantom-mesh/
├── apps/
│   ├── api/                    # ⚙️ Go backend (Fiber)
│   │   ├── api/                #    HTTP handlers, routes, middleware
│   │   ├── core/               #    Config and error types
│   │   ├── honeypots/          #    Adapters: cowrie · opencanary · custom
│   │   ├── intelligence/       #    Fingerprinting, Gemini, GeoIP
│   │   ├── models/             #    Domain models
│   │   ├── orchestrator/       #    Docker orchestration, registry, lifecycle
│   │   ├── repositories/       #    Postgres (+ migrations) · Neo4j · Redis
│   │   └── telemetry/          #    Ingest pipeline, alert engine, adaptive engine
│   └── web/                    # 🖥️ Next.js operator console
│       └── src/
│           ├── app/            #    dashboard · honeypots · sessions · topology · intelligence · alerts
│           ├── components/     #    React Flow nodes, xterm terminal, UI kit
│           └── hooks/          #    useWebSocket live feed
├── services/                   # 🍯 Deceptive services
│   ├── cowrie/                 #    SSH honeypot + Python telemetry forwarder
│   ├── opencanary/             #    Multi-protocol canary + forwarder
│   └── deceptive/              #    Go fake admin / API service
├── infra/
│   ├── postgres/init.sql       # 🐘 Schema: honeypots · sessions · events · alerts · fingerprints
│   └── neo4j/init.cypher       # 🕸️ Graph constraints
├── docs/                       # 📚 The complete project guide
├── scripts/setup_dev.sh        # 🛠️ One-shot setup (generates secrets into .env)
├── .env.example                # ⚙️ Every configuration variable, documented
└── docker-compose.yml          # 🐳 Full stack (honeypots, API, web, stores, socket proxy)
```

---

## 🔒 Security Model

PhantomMesh deploys services that are **meant to be attacked**, so the platform itself is hardened:

| Layer | Protection |
|---|---|
| Operator access | JWT login (HS256, expiry, `alg` pinned), login rate limiting, constant-time credential checks |
| Telemetry | Shared `INGEST_TOKEN` required; events for unregistered honeypots are rejected |
| Network | Honeypots live only on the deception network; databases bind to `127.0.0.1`; Redis requires a password |
| Docker | The API never mounts the Docker socket — it uses a [socket proxy](https://github.com/Tecnativa/docker-socket-proxy) limited to container/image/network calls (no `exec`, volumes or system endpoints) on an internal network |
| Containers | Resource + PID limits, `no-new-privileges`, read-only API container, capability-free fake admin |
| API surface | Restricted CORS, security headers, 1 MB body limit, no internal errors leaked in production |
| Startup | `ENVIRONMENT=production` refuses to start with default secrets |
| AI | Attacker-typed text is fenced and treated as data in Gemini prompts |

**Before exposing it to the internet:**

- 🔐 Run `./scripts/setup_dev.sh` (or set every secret in `.env` yourself) and set `ENVIRONMENT=production`
- 🧱 Run it on infrastructure you own, isolated from production networks
- 🌐 Only publish the honeypot ports; keep the API (8080) and console (3000) behind a VPN or firewall
- ⚖️ Follow the laws and policies that apply to collecting attacker data where you operate

---

## 📚 Documentation

| | Guide | |
|---|---|---|
| 1 | [Concepts](docs/01-concepts.md) | Honeypots, deception, ATT&CK, fingerprinting, JWT, pub/sub, STIX |
| 2 | [Architecture](docs/02-architecture.md) | Components, networks, startup, background workers |
| 3 | [Life of an Attack](docs/03-attack-lifecycle.md) | One attack followed end to end |
| 4 | [Backend Code Tour](docs/04-backend.md) | Every Go package and its key functions |
| 5 | [Intelligence & Adaptive Deception](docs/05-intelligence.md) | Scoring, classification, alerts, Gemini, adaptive rules, STIX |
| 6 | [Data Model](docs/06-data-model.md) | Postgres, Neo4j and Redis in detail |
| 7 | [Honeypots](docs/07-honeypots.md) | Cowrie, OpenCanary, fake admin, event mappings |
| 8 | [Frontend](docs/08-frontend.md) | Console pages, auth flow, live feed |
| 9 | [Security](docs/09-security.md) | Threat model, controls, residual risks |
| 10 | [Operations](docs/10-operations.md) | Setup, configuration, testing, troubleshooting |
| 11 | [Interview Prep](docs/11-interview-prep.md) | Pitches, Q&A, trade-offs |

---

## 🗺️ Roadmap

- [x] **Phase 1: Core infrastructure.** Orchestration, telemetry pipeline, data layer and operator console
- [x] **Phase 2: Adaptive intelligence.** Fingerprinting, classification, threat scoring and adaptive mutation rules
- [x] **Phase 3: Hardening and intelligence.** Auth, alert engine + webhooks, Gemini narratives, banner rotation, scan correlation, GeoIP, STIX export, migrations, socket proxy
- [ ] TAXII server endpoint for pushing STIX bundles
- [ ] Multi-user operator accounts with roles
- [ ] Kubernetes operator in place of the Docker socket proxy

---

<div align="center">

**Built with 🖤 for defenders who'd rather set the trap than spring it.**

⭐ Star the repo if PhantomMesh helped you catch something interesting.

</div>
