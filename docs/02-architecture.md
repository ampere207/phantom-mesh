# 2. Architecture

This page describes every running piece, how they connect, and what happens when the system starts.

---

## 2.1 The big picture

```mermaid
flowchart TB
    subgraph INTERNET["🌐 Internet"]
        X(("Attacker"))
    end

    subgraph DECEPTION["phantommesh_deception — the only network attackers reach"]
        C["Cowrie SSH<br/>:2222"]
        O["OpenCanary<br/>:8181 HTTP · :2121 FTP"]
        F["Fake Admin<br/>:9090"]
        D["Runtime decoys<br/>:20000–20999"]
    end

    subgraph INTERNAL["phantommesh_internal"]
        API["PhantomMesh API (Go/Fiber)<br/>:8080"]
        PG[("PostgreSQL<br/>records")]
        NEO[("Neo4j<br/>graph")]
        RD[("Redis<br/>sessions · pub/sub")]
        WEB["Web console (Next.js)<br/>:3000"]
    end

    subgraph CONTROL["phantommesh_control (internal: no outbound)"]
        PROXY["Docker socket proxy"]
    end

    X --> C & O & F & D
    C & O & F & D -- "POST /telemetry/ingest<br/>+ X-PhantomMesh-Token" --> API
    API --> PG & NEO & RD
    RD -- "pub/sub" --> API
    WEB -- "REST + WebSocket, JWT" --> API
    API -- "TCP 2375" --> PROXY
    PROXY -- "/var/run/docker.sock" --> DOCKER[("Docker Engine")]
    DOCKER -. "create · stop · recreate" .-> DECEPTION
```

The API is the only component on all three networks. That is deliberate: it is the single bridge between the attacker-facing world and everything else.

## 2.2 Components

| Component | Tech | Responsibility | Source |
|---|---|---|---|
| **API** | Go 1.25, Fiber v2, zap | Ingest telemetry, run the pipeline, orchestrate containers, serve REST + WebSocket, auth | [apps/api](../apps/api) |
| **Web console** | Next.js 16, React 19, React Flow, xterm.js, Tailwind 4 | Operator UI | [apps/web](../apps/web) |
| **PostgreSQL 16** | pgx connection pool | Source of truth: honeypots, sessions, events, alerts, fingerprints | [infra/postgres/init.sql](../infra/postgres/init.sql) + [migrate.go](../apps/api/repositories/migrate.go) |
| **Neo4j 5** | neo4j-go-driver | Relationship graph: Attacker → Session → Honeypot, Session → Fingerprint | [repositories/neo4j.go](../apps/api/repositories/neo4j.go) |
| **Redis 7** | go-redis | Active-session map, cooldowns, scan correlation, pub/sub live feed, capped event stream | [repositories/redis.go](../apps/api/repositories/redis.go) |
| **Docker socket proxy** | tecnativa/docker-socket-proxy | Lets the API manage containers without holding the raw Docker socket | [docker-compose.yml](../docker-compose.yml) |
| **Cowrie** | Python, upstream Cowrie + forwarder | Medium-interaction SSH honeypot | [services/cowrie](../services/cowrie) |
| **OpenCanary** | Python, upstream OpenCanary + forwarder | Low-interaction HTTP/FTP/SSH canary | [services/opencanary](../services/opencanary) |
| **Fake admin / fake API** | Go static binary in `scratch` | Convincing login portal that always rejects | [services/deceptive](../services/deceptive) |

## 2.3 The three networks

| Network | Members | Why |
|---|---|---|
| `phantommesh_deception` | honeypots, runtime decoys, API | The attacker-facing segment. A compromised honeypot can reach only the API's ingest endpoint (which needs a token). |
| `phantommesh_internal` | API, Postgres, Neo4j, Redis, web | Data stores never share a network with honeypots. Their host ports are bound to `127.0.0.1`. |
| `phantommesh_control` | API, socket proxy | `internal: true` (no outbound traffic). Only the API can talk to the Docker proxy. |

Honeypots used to be on the internal network too; removing them from it is one of the most important hardening steps — it shrinks the blast radius of a compromised decoy from "every database" to "one authenticated HTTP endpoint".

## 2.4 Three data stores — why not one?

| Store | Used for | Why this store |
|---|---|---|
| **Postgres** | Every record: honeypots, sessions, events, alerts, fingerprints | ACID, foreign keys (deleting a honeypot cascades), JSONB payloads, rich aggregation for the intelligence page, BRIN index for time-ordered events |
| **Neo4j** | "Who is related to whom" | Multi-hop questions ("other IPs that hit the same honeypots", "other IPs with the same fingerprint") are one Cypher pattern instead of several self-joins |
| **Redis** | Hot, short-lived state | Sub-millisecond session lookups on every event, atomic `SETNX` claims, TTL-based cooldowns, Pub/Sub fan-out |

One-liner: **Postgres for truth, Neo4j for relationships, Redis for real time.** Postgres is the only one that must succeed; graph and Redis writes are best-effort and logged on failure.

## 2.5 Startup sequence ([main.go](../apps/api/main.go))

1. Build the logger (colored in development, JSON in production).
2. **Load and validate config** ([config.go](../apps/api/core/config/config.go)). In `ENVIRONMENT=production` the API exits if `JWT_SECRET`, `ADMIN_PASSWORD` or `INGEST_TOKEN` are still defaults or too short.
3. Connect to Postgres, Neo4j and Redis, each with a retry loop (databases may still be booting in compose).
4. **Create Neo4j uniqueness constraints** (Attacker.ip, Session.id, Honeypot.id, Fingerprint.hash).
5. **Run Postgres migrations** under an advisory lock.
6. Build repositories (honeypot, session, event, alert, intel).
7. Connect to Docker (through `DOCKER_HOST`) and ensure the deception network exists.
8. Build the adapter **registry** (image names come from config) and the **orchestrator**.
9. **Register static honeypots** — upsert the three compose sensors under their fixed UUIDs and inspect their containers.
10. Build the **pipeline** (which builds the alert engine, adaptive engine, fingerprinter, Gemini and GeoIP services).
11. Start background workers (below) and the WebSocket subscriber.
12. Create the Fiber app (timeouts, 1 MB body limit, production-safe error handler) and register routes.
13. Listen on `:8080`; on `SIGINT`/`SIGTERM`, cancel the root context and shut down gracefully.

## 2.6 Background workers

| Worker | Interval | Job | Source |
|---|---|---|---|
| Lifecycle monitor | 30 s | Compare DB status with `docker inspect` + a TCP health probe; mark `degraded` after 2 failed probes, recover automatically, detect compose sensors coming back | [lifecycle.go](../apps/api/orchestrator/lifecycle.go) |
| Session reaper | 1 min | Close sessions idle > `SESSION_IDLE_TIMEOUT` (30 min), clear their Redis key, broadcast | [pipeline.go](../apps/api/telemetry/pipeline.go) `StartSessionReaper` |
| Decoy janitor | 1 min | Stop adaptive decoys older than `ADAPTIVE_DECOY_TTL` (2 h, measured from last interaction); apply queued banner rotations | [adaptive.go](../apps/api/telemetry/adaptive.go) `StartDecoyJanitor` |
| WebSocket subscriber | continuous | Subscribe to 3 Redis channels and broadcast to all browsers | [ws.go](../apps/api/api/handlers/ws.go) |

## 2.7 Request access model

| Path | Who can call it | How |
|---|---|---|
| `GET /health` | anyone | — |
| `POST /api/v1/auth/login` | anyone | 10 attempts / minute / IP |
| `POST /api/v1/telemetry/ingest` | honeypots | `X-PhantomMesh-Token: $INGEST_TOKEN` |
| `GET /api/v1/telemetry/stream`, `GET /ws/live` | operators | JWT in `?token=` (browsers can't set headers here) |
| everything else under `/api/v1` | operators | `Authorization: Bearer <JWT>` |

Route registration lives in [routes.go](../apps/api/api/routes.go). Order matters: Fiber group middleware matches by prefix, so the public routes are registered before the authenticated group.

## 2.8 Live update path

```mermaid
sequenceDiagram
    participant P as Pipeline
    participant R as Redis
    participant H as WS hub (1 goroutine)
    participant B as Browser tabs
    P->>R: PUBLISH pm:telemetry:channel / pm:sessions:channel / pm:alerts:channel
    R-->>H: message
    H->>B: write to each client's buffered channel (256)
    Note over H,B: full buffer → message dropped for that client,<br/>never blocks the others
    B->>B: page refetches the affected data
```

Pages also poll every 8–20 s, so if the socket drops the UI still converges. The browser reconnects with exponential backoff (doubling, max 30 s).

---

Next: [Life of an Attack →](03-attack-lifecycle.md)
