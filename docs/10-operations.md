# 10. Operations

How to install, configure, run, test and troubleshoot PhantomMesh.

---

## 10.1 Prerequisites

- Docker + Docker Compose v2
- For local development: Go 1.25+ (older Go versions download the 1.25 toolchain automatically), Node.js 20+
- `openssl` (used by the setup script to generate secrets)

## 10.2 Run the full stack

```bash
git clone https://github.com/ampere207/phantom-mesh.git
cd phantom-mesh
./scripts/setup_dev.sh            # creates .env with random secrets, prints the admin login
docker compose up -d --build
```

| Service | URL |
|---|---|
| Console | http://localhost:3000 (sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env`) |
| API | http://localhost:8080 (`/health` is public) |
| Neo4j Browser | http://localhost:7474 (local only) |

Without `.env`, development defaults are used: login `admin` / `phantommesh`, ingest token `dev-ingest-token-change-me`.

Generate some activity:

```bash
ssh root@localhost -p 2222          # Cowrie; try a few passwords, then run commands
curl http://localhost:9090/login     # fake admin portal
curl http://localhost:8181/          # OpenCanary
```

## 10.3 Local development (API and web outside Docker)

```bash
docker compose up -d postgres redis neo4j
cd apps/api && go run main.go        # uses your local Docker socket
cd apps/web && npm run dev
```

Defaults in [config.go](../apps/api/core/config/config.go) match the compose data stores (including `REDIS_PASSWORD=phantommesh`). Runtime decoys created by a locally running API report to `TELEMETRY_CALLBACK_URL` (default `http://api:8080`), which only resolves inside Docker — set it to an address the containers can reach if you need decoy telemetry in this mode.

## 10.4 Configuration reference

All variables, with comments, are in [.env.example](../.env.example). Grouped:

| Group | Variables | Defaults |
|---|---|---|
| Mode | `ENVIRONMENT` | `development` |
| Operator auth | `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `JWT_SECRET`, `JWT_TTL` | `admin`, `phantommesh`, dev secret, `12h` |
| Ingest | `INGEST_TOKEN`, `TELEMETRY_CALLBACK_URL` | dev token, `http://api:8080` |
| Server | `SERVER_HOST`, `SERVER_PORT`, `CORS_ORIGINS`, `SERVER_BODY_LIMIT_BYTES`, timeouts | `0.0.0.0`, `8080`, localhost:3000, 1 MB |
| Data stores | `POSTGRES_*`, `NEO4J_URI/USER/PASSWORD`, `REDIS_ADDR/PASSWORD/DB` | local values |
| Docker | `DOCKER_HOST`, `DOCKER_NETWORK`, `COWRIE_IMAGE`, `OPENCANARY_IMAGE`, `DECEPTIVE_IMAGE`, `DECOY_PORT_RANGE_START/END` | proxy in compose, `phantommesh_deception`, `phantommesh/*:latest`, 20000–20999 |
| Core sensors | `COWRIE_HONEYPOT_ID`, `OPENCANARY_HONEYPOT_ID`, `FAKE_ADMIN_HONEYPOT_ID` (`none` to skip) | fixed UUIDs |
| AI | `GEMINI_API_KEY`, `GEMINI_MODEL`, `GEMINI_TIMEOUT`, `GEMINI_MIN_INTERVAL` | empty, `gemini-2.5-flash`, `20s`, `60s` |
| GeoIP | `GEOIP_ENABLED`, `GEOIP_ENDPOINT` | `false`, ip-api.com |
| Alerts | `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_MIN_SEVERITY`, `ALERT_DEDUP_WINDOW` | empty, `high`, `15m` |
| Adaptive | `ADAPTIVE_ENABLED`, `ADAPTIVE_MAX_DECOYS`, `ADAPTIVE_DECOY_COOLDOWN`, `ADAPTIVE_DECOY_TTL`, `ADAPTIVE_ROTATION_COOLDOWN` | `true`, `6`, `15m`, `2h`, `10m` |
| Sessions / scans | `SESSION_IDLE_TIMEOUT`, `SCAN_CORRELATION_WINDOW`, `SCAN_CORRELATION_THRESHOLD` | `30m`, `60s`, `3` |

Durations use Go syntax: `90s`, `15m`, `2h`.

## 10.5 Verifying it works

**Automated checks**

```bash
cd apps/api && go vet ./... && go test ./...
cd apps/web && npx tsc --noEmit && npm run build
docker compose config -q
```

**Manual API walkthrough** (with the stack running):

```bash
TOKEN=$(curl -s -XPOST localhost:8080/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"phantommesh"}' | jq -r .token)

# Simulate a Cowrie event (the forwarder normally does this)
curl -s -XPOST localhost:8080/api/v1/telemetry/ingest \
  -H 'X-PhantomMesh-Token: dev-ingest-token-change-me' \
  -d '{"source":"cowrie","honeypot_id":"497f6eca-6276-4993-bfeb-53cbbbba6f08",
       "data":{"eventid":"cowrie.login.success","src_ip":"203.0.113.7","username":"root","password":"toor"}}'

curl -s localhost:8080/api/v1/sessions -H "Authorization: Bearer $TOKEN" | jq '.sessions[0]'
curl -s 'localhost:8080/api/v1/alerts?status=open' -H "Authorization: Bearer $TOKEN" | jq '.alerts[].title'
curl -s localhost:8080/api/v1/honeypots -H "Authorization: Bearer $TOKEN" | jq '.honeypots[] | {name,status,external_port,tags}'
```

Expected: one session for `203.0.113.7`, a "Successful login to honeypot" alert, and a new `internal-ops-…` decoy.

**What the end-to-end test covered** (real Postgres, Redis, Neo4j and Docker): migrations on an old schema; static sensor registration; all auth rejections; Cowrie / OpenCanary / fake-admin formats; one session per attacker under a burst of 15 concurrent events; exact event counts; alerts; adaptive decoy creation on an auto port; scan correlation; port-conflict and validation errors; banner rotation (env changed, same port) surviving restart; STIX export; attacker graph; SSE streaming; WebSocket auth; no duplicate graph nodes.

## 10.6 Day-2 operations

| Task | How |
|---|---|
| Logs | `docker compose logs -f api` (forwarders: `cowrie`, `opencanary`) |
| Upgrade | `git pull && docker compose up -d --build` — migrations apply automatically |
| Reset all data | `docker compose down -v` (deletes volumes!) |
| Stop runtime decoys | Honeypots page, or let the janitor expire them after `ADAPTIVE_DECOY_TTL` |
| Disable adaptive behavior | `ADAPTIVE_ENABLED=false` |
| Back up | `docker exec phantommesh-postgres pg_dump -U phantommesh phantommesh > backup.sql` |
| Inspect the graph | Neo4j Browser → `MATCH (a:Attacker)-[:INITIATED]->(s)-[r]->(h) RETURN a,s,h LIMIT 50` |

## 10.7 Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| API exits: `unsafe production configuration` | Default/short secrets with `ENVIRONMENT=production` | Set the listed variables |
| Console keeps returning to login | Token expired or `JWT_SECRET` changed | Sign in again |
| Browser shows CORS errors | Console origin not in `CORS_ORIGINS` | Add it |
| Forwarder logs `rejected by API: HTTP 401` | Honeypot's `PHANTOMMESH_INGEST_TOKEN` ≠ API's `INGEST_TOKEN` | Use the same value (compose shares one anchor) |
| Forwarder logs `HTTP 404` | `honeypot_id` not registered | Check `*_HONEYPOT_ID` match between API and sensor |
| Deploy fails: `image "phantommesh/…" is not built locally` | Runtime decoys use locally built images | `docker compose build` |
| Deploy returns 409 | Port in use | Pick another or leave it blank |
| Honeypot shows `degraded` | Container running but not accepting TCP | `docker logs <container>` |
| Core sensor shows `stopped`/`error` | Its compose container isn't running | `docker compose up -d cowrie opencanary fake-admin` |
| No AI summaries | `GEMINI_API_KEY` unset (heuristic used) or API error | Check API logs for `AI summary failed` |
| Neo4j constraint warning at startup | Duplicate nodes from an older version | Delete duplicates or wipe the graph (`MATCH (n) DETACH DELETE n`) |

---

Next: [Interview Prep →](11-interview-prep.md)
