# 11. Interview Prep

Everything here is grounded in the actual code. Answers are written the way you would say them, with the reasoning behind them. Links point to the deeper explanation.

---

## 11.1 Pitches

**10 seconds**
> PhantomMesh is an adaptive cyber deception platform: it runs honeypots as containers, turns everything attackers do into scored, ATT&CK-tagged intelligence, and changes the deception network in real time as they attack.

**60 seconds**
> It deploys fake services — an SSH honeypot (Cowrie), a multi-protocol canary (OpenCanary) and a fake admin portal I wrote in Go — as isolated Docker containers. Nobody legitimate touches them, so every interaction is a high-confidence signal. Each honeypot streams its logs to a Go API over an authenticated endpoint. The API normalizes them through an adapter per technology, tags MITRE ATT&CK techniques, groups events into attacker sessions, fingerprints and classifies the attacker, scores them 0–100, summarizes the session with Gemini, and raises alerts. It stores records in Postgres, relationships in Neo4j and hot state in Redis. An adaptive engine reacts: a port scan spawns decoys, a successful login exposes a fake internal portal, and malware activity triggers a banner rotation once the attacker leaves. A Next.js console shows everything live over WebSockets, and the intelligence exports as STIX 2.1.

**2 minutes** — add: the three-network isolation, the Docker socket proxy, JWT + ingest-token auth, the race-free session handling with Redis `SETNX`, and the guardrails (cooldowns, decoy cap, expiry) on the adaptive engine.

## 11.2 Numbers worth remembering

| Fact | Value |
|---|---|
| Honeypot technologies / templates | 3 images, 4 adapters, 5 templates |
| Session definition | attacker IP × honeypot; closes after 30 min idle; Redis key TTL 4 h |
| Threat score | 0–100; ≥ 80 critical |
| Sophistication classes | 5 |
| Alert rules | 9, de-duplicated per 15 min |
| Adaptive rules | 3; cooldowns 15 min / per session / 10 min; max 6 decoys; decoy TTL 2 h |
| Scan correlation | ≥ 3 honeypots in 60 s |
| Background loops | lifecycle 30 s, reaper 1 min, janitor 1 min |
| Gemini throttle | 1 call per session per 60 s |
| Decoy ports | 20000–20999 |
| Container limits | Cowrie 512 MB/0.5 CPU/256 PIDs · OpenCanary 256 MB/0.25/128 · fake admin 128 MB/0.1/64 |
| Login rate limit | 10/min/IP |
| JWT lifetime | 12 h |

---

## 11.3 Architecture questions

**Q: Walk me through what happens when an attacker SSHes into the honeypot and runs a command.**
> Cowrie writes a JSON line; a forwarder in the same container tails the file and POSTs it with the ingest token. The API checks the token and that the honeypot ID is registered, then the Cowrie adapter normalizes it — event type, severity, ATT&CK technique, normalized IP. The pipeline finds or atomically creates the session via Redis, inserts the event into Postgres (the only synchronous write) and returns. Two goroutines then run: one updates counters, the Neo4j graph and publishes to Redis for the live UI; the other reloads the session and its events, recomputes fingerprint, class and score, updates the summary, evaluates alert rules, checks for cross-honeypot scanning, and calls the adaptive engine. Full detail: [Life of an Attack](03-attack-lifecycle.md).

**Q: Why three databases?**
> Different access patterns. Postgres is the source of truth: relational integrity, cascades, JSONB, and aggregate queries for the intelligence page. Neo4j answers relationship questions — "who else hit the same honeypots", "who shares this fingerprint" — as one pattern match instead of multi-hop self-joins. Redis handles hot state: a lookup on every event, atomic claims, TTL cooldowns and pub/sub fan-out. Only the Postgres write is required; the others are best-effort, so a Neo4j outage degrades the graph, not ingestion.

**Q: Why the adapter pattern?**
> Every honeypot logs differently. Each technology implements one interface — normalize events, container env, resources, banner rotation, health check — and the pipeline only sees the interface. A new honeypot is one adapter plus a registry entry; the pipeline, alerts and UI don't change. That's the Strategy pattern and Open/Closed principle.

**Q: How does the live dashboard work?**
> The pipeline publishes to Redis channels. One goroutine in the API subscribes and broadcasts to every WebSocket client through a buffered channel per client; if a client is slow its buffer fills and messages are dropped for that client only, so one slow browser can't stall the others. The browser reconnects with exponential backoff, and pages also poll, so the UI converges even if the socket drops.

**Q: Why Redis pub/sub instead of writing to sockets directly from the pipeline?**
> Decoupling: the pipeline doesn't know or care who's listening, and with several API replicas every replica's hub receives every message, so a browser connected to replica A sees events ingested by replica B.

**Q: How do you keep ingestion fast?**
> Exactly one synchronous must-succeed write: the event insert. Counters, graph, publishing, fingerprinting, Gemini and alerts all run in goroutines with timeouts. Gemini is throttled to once per session per minute, and the honeypot-exists check is cached.

**Q: What's a session and why define it that way?**
> All events from one attacker IP against one honeypot until 30 minutes of inactivity. It's the unit an analyst reasons about — "what did this attacker do on this box". Cross-honeypot views come from the attacker profile, fingerprints and the graph.

**Q: How do you manage container lifecycles?**
> The orchestrator writes the DB record first, then creates the container through the Docker SDK with limits, labels and env, then marks it active — and deletes the record if launch fails. A reconciliation loop every 30 s compares DB state with `docker inspect` plus a TCP health probe, marks honeypots degraded after two failed probes and recovers them automatically — the same desired-vs-actual idea as a Kubernetes controller.

**Q: How do you pick ports for decoys?**
> A port is free if no non-stopped honeypot record holds it, no running container publishes it, it isn't the API port, and no in-flight deployment reserved it (mutex-protected). If Docker still reports a conflict — another process grabbed it — auto-allocated deploys retry up to five times on new ports.

## 11.4 Concurrency & correctness questions

**Q: What race conditions did you find and fix?**
> Two, both found by firing concurrent events at the real stack. First, session creation was check-then-act: eight simultaneous events from one IP created seven sessions. I replaced it with a Redis `SETNX` claim — exactly one request wins and creates the session; the others reuse it, briefly retrying while the row appears. Fifteen concurrent events now produce one session. Second, Neo4j `MERGE` without uniqueness constraints created duplicate Session nodes under concurrency; the API now creates constraints at startup.

**Q: How do you avoid double counting?**
> `event_count` used to be incremented in two places. Now `TouchActivity` is the only increment, and intelligence updates write score/fingerprint/summary without touching counters.

**Q: Concurrent enrichment of the same session?**
> Enrichment is serialized per session with 64 striped mutexes (hash of the session ID picks the lock), which bounds memory while preventing two goroutines from writing conflicting intelligence for one session.

**Q: How do you handle shutdown?**
> One root context; SIGINT/SIGTERM cancels it, every background loop selects on `ctx.Done()`, and Fiber shuts down within a timeout.

**Q: Fiber gotcha?**
> Fiber recycles the request context after the handler returns, so goroutines must never use `c.Context()`. Status broadcasts after deploy/stop use their own background context.

## 11.5 Intelligence questions

**Q: How do you recognize the same attacker across IPs?**
> A behavioral fingerprint: SHA-256 over sorted indicators — SSH client banner or user agent, protocol, the ordered command sequence and HTTP paths. Bots replay identical scripts, so their hash matches across IPs; those sessions form a cluster on the intelligence page, are linked through a Fingerprint node in Neo4j, and trigger a "known actor fingerprint from new IP" alert. If the only signal is the protocol, no fingerprint is produced — otherwise every passive brute-forcer would look like one actor, which I caught in testing.

**Q: Weakness of that fingerprint?**
> It's exact-match: one extra command produces a different hash, so it's great for automation and weak for humans. The improvement is similarity hashing — MinHash/Jaccard over command sets or n-grams — and clustering by distance rather than equality.

**Q: How is the threat score computed?**
> Baseline 10, plus volume (events/5), plus weights: downloads 40, critical events 25, successful logins 15, credential events 20, scans 5, commands 2, capped at 100. It's a transparent heuristic, which is a feature for analysts — every point is explainable.

**Q: How do you classify sophistication?**
> Ordered rules: scanner user agents → automated scanner; ran commands with persistence or more than 50 events → persistent threat; ran commands → interactive human; ≥ 10 auth attempts making up 80% of the session → brute forcer; port scans or automated client libraries → scanner; otherwise unknown probe.

**Q: How do you map to ATT&CK?**
> Adapters tag event-level techniques (T1110 failed logins, T1078 successful login, T1105 downloads, T1046 scans). Shell commands go through an ordered regex rule list: download-and-execute is T1059.004 critical, `authorized_keys` T1098.004, `crontab` T1053.003, `/etc/shadow` T1003.008, miners T1496, discovery commands T1082/T1033/T1016/T1057. Order matters so `curl | sh` matches the dropper rule before plain `curl`.

**Q: How do you use the LLM safely?**
> Three concerns. Cost: one call per session per minute via a Redis lock. Prompt injection: attacker text is fenced in tags and the model is told it's untrusted data. Output safety: summaries are rendered as text, not HTML. Also the key goes in a header so it never lands in logs, and there's a deterministic fallback when the model is unavailable.

**Q: How do you detect port scans if OpenCanary's scan module doesn't work in containers?**
> Correlation in the pipeline: a Redis set per IP of honeypots touched, expiring after 60 s. Three or more distinct honeypots inside the window synthesizes a `port_scan` event (T1046) — once, via a `SETNX` guard — which drives alerts and the decoy rule.

**Q: What does STIX export give you?**
> A standard bundle — indicators for attacker IPs, attack patterns for techniques, and "indicates" relationships — that SIEMs and threat-intel platforms ingest. IDs are UUIDv5 from the IP or technique, so repeated exports update existing objects instead of duplicating.

## 11.6 Adaptive deception questions

**Q: What are the adaptive rules?**
> Port scan → deploy an OpenCanary and a fake admin decoy. Successful login → expose a fake "internal-ops" portal. Critical activity → queue a banner rotation of the attacked honeypot.

**Q: Couldn't an attacker abuse that to exhaust your host?**
> That was a real problem in the first version — every scan event deployed containers. Now: per-IP cooldown of 15 minutes for decoys, once per session for the portal, a cap of 6 live adaptive decoys, PID/memory/CPU limits on each, and a janitor that stops decoys two hours after their last interaction.

**Q: How does banner rotation work, and why is it deferred?**
> Each adapter picks new values — hostname and SSH version for Cowrie, server header and product name for the web portal — and the API recreates the container with those env vars, preserving name, ports, networks and honeypot ID. The original is renamed and kept until the replacement runs, and restored on failure. It's deferred until the attacker's sessions end because recreating the container mid-session would drop their connection — the most obvious "you're in a honeypot" signal there is. Next time they look, their recon is stale.

**Q: Isn't a honeypot that changes suspicious?**
> Real infrastructure changes too — hosts get rebuilt, versions get patched. Rotation happens between visits, not during one, and the banner pools are realistic values. Over-rotation would be suspicious, hence the 10-minute cooldown.

## 11.7 Security questions

**Q: Biggest security risk of the platform itself?**
> Docker control — it's root on the host. The API never touches the socket; it goes through a socket proxy that only allows container, image and network calls, on an internal network only the API can reach. The residual risk is that container *create* is still allowed, so a compromised API could start a privileged container; the next step would be admission policies, rootless Docker, or a Kubernetes operator in a restricted namespace.

**Q: What if a honeypot is fully compromised?**
> The attacker is in a container with no new privileges, PID/memory/CPU limits and — for the Go portal — no capabilities and a read-only filesystem. Honeypots sit only on the deception network: databases, the Docker proxy and the console are unreachable. The only reachable service is the ingest endpoint, which needs the token. With the token they could forge telemetry for other honeypot IDs — per-honeypot tokens or mTLS would close that.

**Q: How is the API authenticated?**
> Operators log in for an HS256 JWT (12 h). Verification pins the algorithm, checks signature with `hmac.Equal`, issuer and expiry. Credentials are compared in constant time; login is rate-limited. Honeypots authenticate with a separate shared ingest token. WebSocket and SSE take the token as a query parameter because browsers can't add headers there, and the logger never records query strings. In production mode the API refuses to start with default secrets.

**Q: Why implement JWT yourself instead of a library?**
> HS256 with fixed claims is small and auditable, avoided a new dependency, and let me pin the algorithm explicitly. It's covered by unit tests for wrong secret, expiry, `alg: none` and tampered payloads. In a larger system I'd use a well-maintained library.

**Q: How do you handle attacker-controlled strings?**
> Parameterized SQL everywhere, React's escaping in the console, HTML escaping in the fake portal, fenced prompts for the LLM, and IP parsing/validation. Credentials attackers type are stored on purpose — they're intelligence, not our secrets.

## 11.8 Data & migration questions

**Q: How do schema changes reach existing deployments?**
> `init.sql` only runs on an empty volume, which is why the original code silently failed when it started writing new columns. Now numbered, idempotent migrations run at API startup inside transactions, recorded in `schema_migrations`, under a Postgres advisory lock so concurrent replicas can't race. I tested it by dropping the new columns from a database and letting the API restore them.

**Q: Why a BRIN index on event timestamps?**
> Events are append-only and naturally ordered by time. BRIN stores min/max per block range, so it's tiny compared to a B-tree and very efficient for time-range scans.

## 11.9 Trade-offs and limitations (be honest)

| Choice / limit | Why | What I'd do next |
|---|---|---|
| Docker + compose, not Kubernetes | Simple single-host deployment; Docker SDK is direct | Kubernetes operator: namespaces, NetworkPolicies, pod security |
| Exact-match fingerprints | Deterministic, explainable | Similarity hashing and distance-based clustering |
| Heuristic scoring | Transparent to analysts | Learn weights from labeled sessions |
| Single admin user | Small scope | Users, roles, audit log |
| Shared ingest token | Simple | Per-honeypot tokens or mTLS |
| Best-effort graph writes | Ingestion must not depend on Neo4j | Outbox/queue with retries |
| Goroutines, no queue | Low latency, simple | Kafka or Redis Streams consumer groups for durability and horizontal scale |
| No data retention policy | Out of scope | Time partitioning + TTL purge |
| Token in localStorage | Simple SPA auth | HttpOnly cookie + CSRF |

## 11.10 Scaling questions

**Q: How would you scale to thousands of honeypots?**
> 1) Put a durable queue (Kafka / Redis Streams consumer groups) between ingest and processing so bursts are absorbed and workers scale horizontally. 2) Run several stateless API replicas — Redis pub/sub already gives every replica the live feed, and the `SETNX` session claim already works across replicas (the login rate limit and the in-memory honeypot cache would move to Redis). 3) Partition `telemetry_events` by time. 4) Replace the Docker host with a Kubernetes operator so decoys schedule across nodes. 5) Batch graph writes.

**Q: What breaks first under load?**
> Per-event enrichment: it reloads up to 200 events per event. I'd make it incremental (update fingerprint and score from the new event) or debounce it per session.

## 11.11 "What did you learn / what was hard?"

- Finding real bugs by testing against real infrastructure, not mocks: a schema mismatch that made every session insert fail on a fresh database, duplicate sessions under concurrency, duplicate graph nodes, and an OpenCanary timestamp format that made all its events fail to parse.
- Designing automation that attackers can't weaponize (cooldowns, caps, expiry, deferred rotation).
- Treating the attacker as an input source to every subsystem — SQL, HTML, logs and even the LLM prompt.

## 11.12 Rapid fire

| Question | Answer |
|---|---|
| Language/framework of the API? | Go 1.25, Fiber v2, zap, pgx, go-redis, neo4j-go-driver, Docker SDK |
| Frontend? | Next.js 16, React 19, TypeScript, Tailwind 4, React Flow, xterm.js |
| How are honeypots isolated? | Separate containers, deception-only network, limits, no-new-privileges |
| How does a honeypot report? | Sidecar/built-in forwarder → `POST /telemetry/ingest` + token |
| Where's the source of truth? | Postgres |
| What triggers decoys? | High-severity port scan (sensor or correlated) |
| What happens to old decoys? | Stopped 2 h after last interaction; record kept |
| How are alerts delivered? | DB + WebSocket + optional Slack-compatible webhook |
| Tests? | Go unit tests for auth, classification, parsing, fingerprints, Docker helpers; end-to-end run against real services |
| Live feed protocol? | WebSocket (`/ws/live`), SSE as fallback |

## 11.13 Study checklist

- [ ] Explain the 60-second pitch without notes
- [ ] Draw the three networks and say who can reach whom
- [ ] Walk through the attack lifecycle in 12 steps
- [ ] Explain why three databases
- [ ] Explain the adapter interface and how to add a honeypot
- [ ] Explain `SETNX` session claiming and the race it fixes
- [ ] List the three adaptive rules and their guardrails
- [ ] Explain fingerprint + score + classification and one weakness of each
- [ ] Explain the socket proxy and the remaining Docker risk
- [ ] Name three things you'd do next and why

---

Back to the [index](README.md).
