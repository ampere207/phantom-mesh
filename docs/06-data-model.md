# 6. Data Model

PhantomMesh stores data in three places. Postgres is the source of truth; Neo4j and Redis are derived and best-effort.

---

## 6.1 PostgreSQL

Schema: [infra/postgres/init.sql](../infra/postgres/init.sql) (runs once when the volume is created) + [migrate.go](../apps/api/repositories/migrate.go) (runs at every API start, applies only what's missing).

```mermaid
erDiagram
    honeypots ||--o{ sessions : "has"
    honeypots ||--o{ telemetry_events : "emits"
    honeypots ||--o{ alerts : "raises"
    sessions ||--o{ telemetry_events : "groups"
    sessions ||--o{ alerts : "about"
    sessions ||--o| attacker_fingerprints : "profiled by"
```

### `honeypots` — every deployed or registered sensor
| Column | Notes |
|---|---|
| `id` UUID PK | Fixed UUIDs for compose sensors; random for API-deployed ones |
| `name`, `type`, `protocol`, `description` | `type` ∈ `cowrie`, `opencanary`, `fake_admin`, `custom_api` |
| `status` | `pending`, `deploying`, `active`, `degraded`, `mutating`, `stopped`, `error` |
| `container_id`, `container_name`, `image_name` | Docker identity |
| `bind_address`, `external_port`, `internal_port` | Host port ↔ container port |
| `config` JSONB | Banner settings (`hostname`, `ssh_version`, `app_name`, …), `managed_by` |
| `tags` JSONB | e.g. `["static","core"]`, `["adaptive","trigger:port_scan","attacker:1.2.3.4"]`, `banner-rotated` |
| `interaction_count`, `session_count`, `last_interaction` | Counters |
| `deployed_at`, `created_at`, `updated_at` | |

### `sessions` — one attacker IP against one honeypot
| Column | Notes |
|---|---|
| `id` UUID PK, `honeypot_id` FK (cascade) | |
| `attacker_ip`, `attacker_port`, `protocol` | IP always normalized (no port) |
| `status` | `active` → `closed` (manual or 30-min idle reaper) |
| `username`, `password` | Latest credentials tried (attacker-supplied data, stored on purpose) |
| `client_version`, `user_agent` | Client identity |
| `geo_country`, `geo_city`, `asn`, `asn_org` | Optional GeoIP |
| `threat_score`, `fingerprint`, `sophistication`, `behavioral_summary` | Enrichment output (*added by migration 1*) |
| `tags` JSONB | `fp:<16 hex>`, `soph:<label>` |
| `event_count`, `started_at`, `last_activity_at`, `closed_at`, `duration_seconds` | |

### `telemetry_events` — every normalized event
| Column | Notes |
|---|---|
| `id`, `session_id` (nullable FK, `SET NULL`), `honeypot_id` FK | |
| `source` | `cowrie`, `opencanary`, `fake_admin`, `custom_api`, `correlation` |
| `event_type` | `connection`, `disconnection`, `authentication`, `command`, `file_access`, `file_download`, `port_scan`, `http_request`, `credential`, `alert`, `custom` |
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `attacker_ip`, `protocol`, `payload` JSONB, `raw` | Original data kept for forensics |
| `command`, `username`, `password`, `file_path`, `http_method`, `http_path`, `user_agent` | Extracted fields |
| `mitre_tactic`, `mitre_technique` | ATT&CK tagging |
| `auth_success` BOOLEAN NULL | true / false / unknown (*migration 2*) |
| `timestamp` | B-tree index + **BRIN** index (tiny, ideal for append-only time-ordered data) |

### `alerts`
`id`, `session_id` (nullable), `honeypot_id`, `title`, `description`, `severity`, `event_ids UUID[]`, `mitre_tactic`, `mitre_technique`, `is_resolved`, `created_at`, `resolved_at`. Index `(session_id, title, created_at DESC)` serves the de-duplication check (*migration 4*).

### `attacker_fingerprints` — one profile per session
`session_id` (unique), `attacker_ip`, `fingerprint`, `sophistication`, `threat_score` (*migration 3*), `os_guess`, `tool_guess`, `ttps TEXT[]`, `capabilities TEXT[]`, `is_automated`, `is_known_actor`, `actor_cluster`, `risk_level`, `computed_at`.

### `schema_migrations`
`version`, `name`, `applied_at`. Migrations: 1 session intelligence columns, 2 event auth outcome + technique index, 3 fingerprint profile columns, 4 alert dedup index. Each is idempotent (`ADD COLUMN IF NOT EXISTS`) and runs in its own transaction under `pg_advisory_lock`.

## 6.2 Neo4j graph

```mermaid
flowchart LR
    A["(:Attacker)<br/>ip · first_seen · last_seen · session_count"] -- ":INITIATED" --> S["(:Session)<br/>id · ip · created_at"]
    S -- ":ATTACKED {event_type, count, first_at, last_at}" --> H["(:Honeypot)<br/>id · name · type"]
    S -- ":EXHIBITS" --> F["(:Fingerprint)<br/>hash · sophistication"]
```

- One `ATTACKED` relationship per (session, honeypot, event type); its `count` increments.
- A session has at most one `EXHIBITS` edge; it is replaced when the fingerprint changes.
- **Uniqueness constraints** (created at startup): `Attacker.ip`, `Session.id`, `Honeypot.id`, `Fingerprint.hash`. Without them, concurrent `MERGE`s created duplicate nodes — found and fixed during testing.

Queries used by the API:

```cypher
// Attack path of a session
MATCH (a:Attacker)-[:INITIATED]->(s:Session {id: $id})-[r:ATTACKED]->(h:Honeypot)
RETURN a.ip, h.name, r.event_type, r.count ORDER BY r.first_at

// Other attackers who hit the same honeypots
MATCH (a1:Attacker {ip: $ip})-[:INITIATED]->(:Session)-[:ATTACKED]->(h)
MATCH (a2:Attacker)-[:INITIATED]->(:Session)-[:ATTACKED]->(h) WHERE a1 <> a2
RETURN DISTINCT a2.ip

// Other attackers with the same behavioral fingerprint
MATCH (a1:Attacker {ip: $ip})-[:INITIATED]->(:Session)-[:EXHIBITS]->(f)
MATCH (a2:Attacker)-[:INITIATED]->(:Session)-[:EXHIBITS]->(f) WHERE a1 <> a2
RETURN DISTINCT a2.ip
```

You can explore it in the Neo4j Browser at http://localhost:7474.

## 6.3 Redis keys

| Key / channel | Type | TTL | Purpose |
|---|---|---|---|
| `pm:session:active:<honeypot>:<ip>` | string → session ID | 4 h (refreshed) | Fast session lookup; claimed atomically with `SETNX` |
| `pm:summary:<session>` | string | `GEMINI_MIN_INTERVAL` (60 s) | Throttle Gemini calls |
| `pm:scan:<ip>` | set of honeypot IDs | `SCAN_CORRELATION_WINDOW` (60 s) | Scan correlation |
| `pm:scan:fired:<ip>` | string | 5 × window | Don't re-fire the same scan |
| `pm:adaptive:decoys:<ip>` | string | `ADAPTIVE_DECOY_COOLDOWN` (15 min) | Rule 1 cooldown |
| `pm:adaptive:expose:<session>` | string | `ADAPTIVE_DECOY_TTL` (2 h) | Rule 2 cooldown |
| `pm:adaptive:rotate:<honeypot>` | string | `ADAPTIVE_ROTATION_COOLDOWN` (10 min) | Rule 3 cooldown |
| `pm:adaptive:rotation:pending` | hash honeypot → queued-at | — | Deferred rotations |
| `pm:events:stream` | stream, `MAXLEN 10000` | — | Recent event history |
| `pm:telemetry:channel` | pub/sub | — | `telemetry_event`, `status_update` messages |
| `pm:sessions:channel` | pub/sub | — | `session_update` messages |
| `pm:alerts:channel` | pub/sub | — | `alert` messages |

Pub/sub message envelope: `{"type": "...", "timestamp": "...", "payload": {...}}`.

Redis is configured with `maxmemory 256mb`, `allkeys-lru`, AOF persistence and a password.

## 6.4 Retention

There is no automatic purge: events accumulate. The BRIN index keeps time-range queries cheap; for long-running deployments you would add time-based partitioning or a periodic `DELETE … WHERE timestamp < now() - interval '90 days'`.

---

Next: [Honeypots →](07-honeypots.md)
