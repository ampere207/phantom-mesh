# 4. Backend Code Tour (Go API)

The API lives in [apps/api](../apps/api). It is a layered design: handlers never write SQL, repositories never know about HTTP, and everything is wired explicitly in `main.go` (manual dependency injection, no globals).

```
apps/api/
├── main.go                 wiring, startup, graceful shutdown
├── api/
│   ├── routes.go           every route + which auth applies
│   ├── handlers/           HTTP → domain calls (one file per area)
│   └── middleware/         auth, CORS, security headers, logging, rate limit
├── core/
│   ├── auth/               JWT (HS256) + constant-time compare
│   ├── config/             env → Config, production validation
│   └── errors/             typed APIError (status + code)
├── models/                 plain structs (Honeypot, Session, TelemetryEvent, Alert, …)
├── honeypots/              Adapter interface, shared helpers, one package per technology
├── orchestrator/           container lifecycle, registry, lifecycle monitor
├── telemetry/              pipeline, ingester, publisher, alert engine, adaptive engine
├── intelligence/           fingerprinting, Gemini, GeoIP
├── repositories/           Postgres repos + migrations, Neo4j, Redis keys
└── utils/docker.go         Docker SDK wrapper
```

Dependency direction (no cycles): `handlers → telemetry → orchestrator → honeypots / repositories / utils`, and `telemetry → intelligence`. Because `orchestrator` cannot import `telemetry`, the lifecycle monitor reports status changes through a callback that `main.go` wires to the publisher.

---

## 4.1 `core/`

### [config/config.go](../apps/api/core/config/config.go)
- `Load()` reads env vars (and `.env`) into typed sub-configs: `Server`, `Auth`, `Postgres`, `Neo4j`, `Redis`, `Docker`, `Gemini`, `Telemetry`, `Adaptive`, `Alerts`, `GeoIP`, plus `Static` (compose sensors).
- `Validate()` checks the decoy port range always, and in production rejects default/short secrets.
- `getEnvNonEmpty` treats `VAR=` the same as unset, so an empty compose variable cannot silently produce an empty secret.

### [auth/jwt.go](../apps/api/core/auth/jwt.go)
- `Issue(secret, subject, role, ttl)` → `header.payload.signature`.
- `Verify` checks: three parts, header `alg == HS256` (rejects `none` / algorithm confusion), HMAC with `hmac.Equal`, issuer, subject, expiry.
- `SecureCompare` hashes both sides with SHA-256 then `subtle.ConstantTimeCompare` (no timing or length leak).
- Unit tests: [jwt_test.go](../apps/api/core/auth/jwt_test.go) (wrong secret, expired, `alg=none`, tampered payload).

### [errors/errors.go](../apps/api/core/errors/errors.go)
`APIError{Status, Code, Message}` with constructors (`NotFound`, `BadRequest`, `Conflict`, `OrchestrationError`…). Handlers return `{error, message}` JSON.

## 4.2 `api/`

### [routes.go](../apps/api/api/routes.go)
Global middleware: `RequestLogger` → `SecurityHeaders` → `CORS`. Then public routes, ingest (token), SSE (JWT via query), the protected group (JWT via header), and `/ws/live` (JWT via query). The full endpoint list is in the [README](../README.md#-api-reference).

### [middleware/](../apps/api/api/middleware)
| Function | Purpose |
|---|---|
| `RequireAuth(secret, allowQueryToken)` | Bearer JWT; `?token=` only where browsers can't send headers. Puts `user` in `c.Locals`. |
| `RequireIngestToken(token)` | `X-PhantomMesh-Token` or Bearer, constant-time. |
| `CORS(origins)` | Reflects only configured origins, sets `Vary: Origin`. |
| `SecurityHeaders` | `nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `no-store`, restrictive CSP. |
| `RequestLogger(log)` | zap log per request; never logs query strings (they may hold tokens). |
| `RateLimit(max, window)` | In-memory fixed window per IP with `Retry-After`; used on login. |

### [handlers/](../apps/api/api/handlers)
| File | Endpoints | Notes |
|---|---|---|
| `auth.go` | login, me | Evaluates both username and password comparisons every time. |
| `honeypot.go` | templates, CRUD, stop, restart, rotate, status, sessions | `orchestrationError` maps sentinel errors → 400/404/409. Status broadcasts run in goroutines with their **own** context (Fiber recycles `*fiber.Ctx` after the handler returns). |
| `session.go` | list (`?status=all`), get, events, close | Close goes through the pipeline so the Redis key is cleared. |
| `telemetry.go` | ingest, recent events, SSE stream | SSE subscribes to Redis and relays messages + 15 s heartbeat. |
| `alerts.go` | list (`open/resolved/all`), resolve | |
| `intelligence.go` | summary, attacker detail, session path, STIX export | STIX IDs are deterministic UUIDv5s, so re-exports update rather than duplicate. |
| `topology.go` | topology graph | Server computes node positions: Internet on top, honeypots in a row, attackers above. |
| `ws.go` | `/ws/live` hub | One Redis subscriber → per-client buffered channel (256) → writer goroutine; slow clients drop messages; ping every 30 s. |

## 4.3 `models/`
Plain structs with JSON tags. Notable fields:
- `TelemetryEvent.AuthSuccess *bool` — tri-state (unknown / success / failure); persisted.
- `TelemetryEvent.ClientVersion` — not persisted (`db:"-"`); copied to the session.
- `Session.Fingerprint`, `Sophistication`, `BehavioralSummary`, `ThreatScore`, geo fields, `Tags`.
- `HoneypotStatus`: `pending → deploying → active`, plus `degraded`, `mutating`, `stopped`, `error`.
- [intelligence.go](../apps/api/models/intelligence.go): response shapes for the Intelligence page.

## 4.4 `honeypots/` — the adapter layer

[types.go](../apps/api/honeypots/types.go) defines the contract:

```go
type Adapter interface {
    Type() models.HoneypotType
    ImageName() string
    DefaultPort() int                 // port inside the container
    Protocol() models.Protocol
    ContainerEnv(hp) []string         // adapter-specific env (banners, names)
    ContainerLabels(hp) map[string]string
    Resources() ResourceLimits        // memory, CPU, PIDs, drop-all-caps
    NormalizeEvent(raw) (*models.TelemetryEvent, error)
    RotateBanner(hp, seed) map[string]interface{}   // new identity as config changes
    HealthCheck(ctx, hp) error        // TCP dial over the deception network
    Teardown(ctx, hp) error
}
```

[common.go](../apps/api/honeypots/common.go) holds shared helpers: `NormalizeIP`, `TCPHealthCheck`, `StandardLabels`, `PickDifferent` (banner pools), and **`ClassifyCommand`** — an ordered list of regex rules mapping shell commands to severity + ATT&CK (see [Intelligence](05-intelligence.md#52-command-classification)).

Implementations: [cowrie](../apps/api/honeypots/cowrie/adapter.go), [opencanary](../apps/api/honeypots/opencanary/adapter.go), [custom](../apps/api/honeypots/custom/adapter.go) (fake admin + fake API share one image). Details in [Honeypots](07-honeypots.md).

## 4.5 `orchestrator/`

### [registry.go](../apps/api/orchestrator/registry.go)
`NewRegistry(dockerCfg)` registers the four adapters with image names from config, and `Templates()` returns the five deployable templates shown in the UI (Cowrie, OpenCanary, fake admin, DevOps profile, SaaS profile).

### [orchestrator.go](../apps/api/orchestrator/orchestrator.go)
| Method | What it does |
|---|---|
| `Deploy(req)` | Validate (known type, name regex, port range) → strip any `static` tag → port: auto-allocate if 0 else reserve (409 if taken) → **insert DB row first** → `launch` → on port race retry up to 5 times on new ports → on failure **delete the row** → mark active, register in Neo4j. |
| `launch(hp, adapter)` | Builds a `DeploymentSpec` = adapter env + **common env** (`PHANTOMMESH_API_URL`, `PHANTOMMESH_HONEYPOT_ID`, `HONEYPOT_ID`, `PHANTOMMESH_INGEST_TOKEN`) + labels + resources, and runs it. |
| `Stop(id)` | Adapter teardown; API-made containers are removed, compose containers are only stopped. |
| `Restart(id)` | Compose sensors: `docker restart`. API decoys: remove old container, relaunch **under the same honeypot ID** (history stays attached). |
| `Delete(id)` | Refuses static honeypots (`ErrStaticHoneypot` → 409). |
| `RotateBanner(id, seed)` | Adapter picks new banners → config updated → status `mutating` → `RecreateWithEnv` → status `active` with the new container ID. |
| `Mutate(id, updates)` | Metadata only (tags, description, config). |
| `RegisterStatic(statics)` | Upserts compose sensors with tags `static`, `core`; looks up their real container state. |
| `allocatePort / reservePort` | Free = not held by a non-stopped honeypot row, not published by any running container, not the API port, not reserved by an in-flight deploy (mutex-protected map). Range `20000–20999`. |

`containerRef(hp)` addresses compose sensors **by name** (compose may recreate them with a new ID) and others by ID.

### [lifecycle.go](../apps/api/orchestrator/lifecycle.go)
Every 30 s for each active/deploying/degraded honeypot (and stopped/error **static** ones): inspect container → if running, TCP health check → after 2 consecutive failures `degraded`, on success back to `active` → write drift to DB and call the status callback.

## 4.6 `utils/docker.go`

[docker.go](../apps/api/utils/docker.go) wraps the Docker SDK:
- `RunContainer(spec)` — ensures the image (local first; for `phantommesh/*` images a clear "run docker compose build" error), port binding, memory/CPU/PID limits, `no-new-privileges`, and for capability-free adapters `CapDrop: ALL` + read-only root FS; removes the container if start fails.
- `RecreateWithEnv(ref, overrides)` — **safe in-place replacement**: inspect → stop → rename original to `<name>-pm-old-<ts>` → create an identical container (same config, host config, networks and aliases) with merged env → start → remove the original. On any failure it removes the new one, renames the original back and restarts it.
- `PublishedPorts`, `StopContainer(ref, remove)`, `RestartContainer`, `InspectContainer` (maps Docker states to honeypot statuses), `EnsureNetwork`, `IsPortConflict`, `ShortID`.

## 4.7 `telemetry/`

| File | Role |
|---|---|
| [ingester.go](../apps/api/telemetry/ingester.go) | `source` string → honeypot type (with aliases like `devops`, `saas`) → adapter → normalized event. |
| [pipeline.go](../apps/api/telemetry/pipeline.go) | The heart: `Ingest → process → bookkeeping + enrich`, session resolution, scan correlation, session reaper, flexible timestamp parsing. |
| [publisher.go](../apps/api/telemetry/publisher.go) | Wraps messages as `{type, timestamp, payload}` and publishes to Redis channels; also `XADD` to a capped stream. |
| [alerts.go](../apps/api/telemetry/alerts.go) | Alert rules, de-duplication, persistence, broadcast, webhook. |
| [adaptive.go](../apps/api/telemetry/adaptive.go) | The three adaptive rules, cooldowns, decoy cap, janitor, deferred rotations. |

Pipeline call graph:

```
Ingest(raw)
 ├─ honeypotKnown (cached)            → 404 if not registered
 ├─ ingester.Normalize                 → adapter.NormalizeEvent
 └─ process(event)
     ├─ resolveSession  (Redis GET/SETNX, Postgres)
     ├─ eventRepo.Insert               ← only synchronous must-succeed write
     ├─ sessionRepo.UpdateIdentity     (if UA / client version / creds present)
     ├─ go bookkeeping   → counters, TouchActivity, Neo4j edge, publish
     └─ go enrich        → per-session lock
          ├─ updateIntelligence → fingerprint, classify, score, summary, save, graph, publish
          ├─ alerts.Evaluate
          ├─ correlateScan → maybe synthetic port_scan → alerts + adaptive
          └─ adaptiveEngine.HandleEvent
```

## 4.8 `intelligence/`
- [fingerprint.go](../apps/api/intelligence/fingerprint.go): `ComputeHash`, `ClassifyAttacker`, `CalculateThreatScore`, `BuildProfile` (TTPs, capabilities, tool/OS guess, risk level, cluster ID).
- [gemini.go](../apps/api/intelligence/gemini.go): REST call to `generativelanguage.googleapis.com` with the key in the `x-goog-api-key` header; prompt fences attacker text; `HeuristicSummary` fallback.
- [geoip.go](../apps/api/intelligence/geoip.go): optional ip-api.com lookups, skips private/loopback IPs, 24 h in-memory cache.

## 4.9 `repositories/`

| File | Contents |
|---|---|
| [migrate.go](../apps/api/repositories/migrate.go) | Numbered migrations, `schema_migrations`, advisory lock, one transaction per migration. |
| [honeypot_repo.go](../apps/api/repositories/honeypot_repo.go) | CRUD, status, counters, `UsedPorts`, `ListRunningWithTag` (JSONB `@>`), `UpsertStatic`. |
| [session_repo.go](../apps/api/repositories/session_repo.go) | Create/get/list, `TouchActivity`, `UpdateIdentity`, `UpdateIntelligence`, `UpdateGeo`, `CloseIdle … RETURNING`, `CountActiveByHoneypot`. |
| [event_repo.go](../apps/api/repositories/event_repo.go) | Insert (nullable `session_id`), list by session (newest or chronological), recent. |
| [alert_repo.go](../apps/api/repositories/alert_repo.go) | Insert, `RecentlyRaised` (dedup), list, resolve, count open. |
| [intel_repo.go](../apps/api/repositories/intel_repo.go) | `Summary` aggregations, `TopAttackers`, `TechniquesForIPs`, `UpsertFingerprint`, `FingerprintSeenElsewhere`. |
| [neo4j.go](../apps/api/repositories/neo4j.go) | `EnsureSchema`, merges, `RecordInteraction`, `LinkFingerprint`, `GetAttackPath`, `GetRelatedAttackers`, `GetFingerprintSiblings`. |
| [redis.go](../apps/api/repositories/redis.go) | Client + key/channel names. |

Repositories return `repositories.ErrNotFound` for missing rows so handlers can answer 404 instead of 500.

## 4.10 Tests

```bash
cd apps/api && go test ./...
```

Unit tests cover JWT, IP normalization, command classification, banner selection, env merging, port-conflict detection, timestamp parsing, fingerprint determinism, classification and score capping. The end-to-end behavior (sessions, alerts, adaptive decoys, rotation, STIX, SSE, WebSocket auth, race safety) was verified against real Postgres/Redis/Neo4j/Docker — see [Operations](10-operations.md#105-verifying-it-works).

---

Next: [Intelligence & Adaptive Deception →](05-intelligence.md)
