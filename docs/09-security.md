# 9. Security

A deception platform has an unusual threat model: **parts of it are supposed to be attacked.** The job is to make sure that attacking the bait never gives access to anything else.

---

## 9.1 What we protect

| Asset | Why it matters |
|---|---|
| The host running Docker | Control of the Docker API = root on the host |
| Postgres / Neo4j / Redis | Collected intelligence; also a pivot point |
| The operator API and console | Can deploy containers and read all data |
| Integrity of telemetry | Forged events could poison intelligence or trigger the adaptive engine |
| Secrets | JWT secret, ingest token, admin password, DB passwords, Gemini key |

## 9.2 Who attacks it

1. **Internet attackers hitting honeypots** — expected; they may fully compromise a honeypot container.
2. **A compromised honeypot** trying to pivot — the realistic worst case.
3. **Anyone who can reach the API or console** — if exposed.
4. **Attacker-controlled content** flowing into our own systems: commands, usernames, user agents (log injection, XSS, prompt injection).

## 9.3 Controls, layer by layer

### Network isolation
- Honeypots are **only** on `phantommesh_deception`. From inside a compromised honeypot, the only other reachable thing is the API.
- Postgres, Neo4j and Redis publish ports on `127.0.0.1` only and share no network with honeypots.
- The Docker proxy lives on `phantommesh_control` (`internal: true`), reachable only by the API.

### Docker access (least privilege)
- The API never mounts `/var/run/docker.sock`. It talks to **tecnativa/docker-socket-proxy** with only `CONTAINERS`, `IMAGES`, `NETWORKS` and `POST` enabled; `EXEC`, `VOLUMES`, `SWARM`, `SYSTEM`, `SECRETS`, `BUILD`, `COMMIT` are off. So even a compromised API cannot `docker exec` into the host's other containers or mount host paths through new volumes.
- The proxy mounts the socket read-only and runs with `no-new-privileges`.

### Container hardening
- Memory, CPU and **PID** limits (fork-bomb protection) on every honeypot and decoy.
- `no-new-privileges` everywhere; Cowrie drops root via `gosu`.
- Fake admin: `cap_drop: ALL`, read-only root FS, `scratch` image (no shell to land in).
- API container: `read_only: true`, `no-new-privileges`, `scratch` image.

### Operator authentication
- HS256 JWT with 12 h expiry; algorithm pinned (rejects `alg: none` and other algorithms); issuer and subject checked.
- Credentials compared in constant time; both comparisons always evaluated.
- Login limited to 10 attempts per minute per IP (`Retry-After` header).
- `?token=` accepted only on `/ws/live` and the SSE stream; the request logger never logs query strings.

### Telemetry integrity
- `POST /telemetry/ingest` requires the shared `INGEST_TOKEN` (constant-time check).
- `honeypot_id` must be a registered honeypot, otherwise 404.
- Callers can't create a honeypot tagged `static` (the tag is stripped).
- Timestamps more than 5 minutes in the future are replaced; IPs are parsed and normalized.

### Web/API surface
- CORS reflects only `CORS_ORIGINS` (verified: an `Origin: https://evil.example` gets no CORS header).
- Security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.
- 1 MB request body limit; list endpoints clamp `limit`.
- In production, 5xx responses never include internal error text.
- All SQL uses parameters (pgx); no string-built queries with user input (the only `fmt.Sprintf` in SQL inserts an already-clamped integer `LIMIT`).

### Attacker-controlled content
- React escapes everything it renders, so a username like `<script>` displays as text.
- The fake admin page HTML-escapes its app name and error messages.
- Gemini prompts fence attacker text in `<timeline>` tags and instruct the model to treat it as data only.
- The login page only redirects to same-site paths.

### Secrets and configuration
- `.env` is git-ignored; [.env.example](../.env.example) documents every variable.
- `./scripts/setup_dev.sh` generates random `JWT_SECRET`, `INGEST_TOKEN` and `ADMIN_PASSWORD`.
- `ENVIRONMENT=production` refuses to start if `JWT_SECRET` < 32 chars or default, `ADMIN_PASSWORD` < 12 chars or default, `INGEST_TOKEN` < 24 chars or default.
- Redis requires a password; Gemini's key travels in a header, not the URL.

### Safe automation
- Adaptive actions have cooldowns, a decoy cap and an expiry, so an attacker can't make the platform exhaust the host by scanning.
- Banner rotation keeps the original container until the replacement is running and rolls back on failure.
- Failed deployments delete their record instead of leaving junk.

## 9.4 Verified behaviors

| Test | Result |
|---|---|
| Protected endpoint without token | 401 |
| Wrong password | 401 |
| Forged `alg: none` token | 401 |
| Ingest without token | 401 |
| Ingest for an unknown honeypot | 404 |
| `?token=` on a normal REST endpoint | 401 |
| WebSocket without / with bad token | rejected |
| Deploy on a used port | 409 |
| Deploy with name `<script>` | 400 |
| Delete a compose sensor | 409 |
| Decoy container | `CapDrop=[ALL]`, read-only, `no-new-privileges`, PIDs 64, 128 MB |

## 9.5 Residual risks (know these for interviews)

| Risk | Why it remains | Mitigation path |
|---|---|---|
| Docker proxy still allows container create | Orchestration needs it; a compromised API could start a privileged container | Admission rules / OPA in front of the proxy, rootless Docker, or a Kubernetes operator with a restricted namespace |
| Single shared ingest token | A compromised honeypot holds it and could forge events for other honeypot IDs | Per-honeypot tokens or mTLS, bound to `honeypot_id` |
| Single admin account | No roles or audit per user | Multi-user accounts, RBAC, audit log |
| Token in `localStorage` | Readable by XSS (none known; React escapes output) | HttpOnly cookie + CSRF protection |
| In-memory login rate limit | Per instance; resets on restart | Redis-backed limiter |
| GeoIP over HTTP (when enabled) | Free tier is HTTP | Local MaxMind database |
| Medium-interaction Cowrie | Emulation bugs could be exploited | Keep Cowrie updated; it's still sandboxed by the controls above |
| No TLS inside compose | Assumes a trusted host | TLS termination in front of the API/console; DB TLS (`POSTGRES_SSLMODE`) |

## 9.6 Production checklist

- [ ] `./scripts/setup_dev.sh` (or set every secret) and `ENVIRONMENT=production`
- [ ] Change `POSTGRES_PASSWORD`, `NEO4J_PASSWORD`, `REDIS_PASSWORD`
- [ ] Only expose honeypot ports publicly; keep 8080/3000 behind a VPN or firewall, with TLS
- [ ] Set `CORS_ORIGINS` to the console's real origin
- [ ] Decide on `GEOIP_ENABLED` and `GEMINI_API_KEY` (both send attacker data to third parties)
- [ ] Run on a dedicated host isolated from production systems
- [ ] Check local law on collecting attacker data

---

Next: [Operations →](10-operations.md)
