# 1. Concepts You Need First

PhantomMesh mixes security ideas with distributed-systems ideas. This page explains each one in plain terms and says exactly where it shows up in the project. If you understand this page, the rest of the docs will read easily.

---

## Part A — Security concepts

### Honeypots

A **honeypot** is a system that looks real but exists only to be attacked. It has no real users and no real data, so:

- **Any interaction is suspicious.** Logins, scans and commands against it have near-zero false positives — unlike an IDS on a busy production network.
- **You see the attacker's playbook.** Which passwords they try, what commands they run, what malware they download.
- **You waste their time** on something worthless.

Honeypots are classified by how real they are:

| Level | What it emulates | Risk | In PhantomMesh |
|---|---|---|---|
| Low interaction | Just enough to log a probe or login attempt | Very low | OpenCanary, fake admin portal |
| Medium interaction | A convincing fake shell / file system, but no real OS | Low | Cowrie SSH |
| High interaction | A real OS the attacker can fully use | High (could be weaponized) | Not used |

### Deception and "moving target" defense

Static honeypots never change, so attackers learn to spot them (same banner, same hostname forever). **Deception platforms** treat honeypots as infrastructure that reacts. PhantomMesh does this three ways:

1. **More decoys** appear when someone scans — the attack surface grows in front of them.
2. **A fake internal portal** appears when someone logs in — rewarding them with a "next step" that is also fake.
3. **Banners rotate** after malicious activity — the hostname, SSH version and web server header change, so the attacker's reconnaissance is stale next time.

### MITRE ATT&CK

[MITRE ATT&CK](https://attack.mitre.org/) is the industry catalog of attacker behavior:

- **Tactic** = the attacker's goal (the *why*): Reconnaissance, Initial Access, Execution, Persistence, Credential Access, Command and Control, Impact…
- **Technique** = how they achieve it, with an ID: `T1110` Brute Force, `T1078` Valid Accounts, `T1105` Ingress Tool Transfer. Sub-techniques add a suffix: `T1059.004` = Unix Shell.

Tagging events with ATT&CK means a security team (SOC) can understand them immediately and feed them into detections and reports. PhantomMesh tags every event in its adapters, and classifies every shell command individually ([honeypots/common.go](../apps/api/honeypots/common.go)).

### Fingerprinting

IP addresses are cheap — attackers rotate them constantly. Behavior is harder to change: the same bot runs the same script with the same SSH client every time. A **behavioral fingerprint** hashes that behavior so the same tool or operator is recognized across IPs. PhantomMesh builds a SHA-256 over client banner, user agent, command sequence and HTTP paths.

### Threat intelligence and STIX

**Threat intelligence** is attacker data packaged so other tools can use it. **STIX 2.1** is the standard JSON format for it: *indicators* (e.g. "this IP is malicious"), *attack patterns* (ATT&CK techniques) and *relationships* between them. PhantomMesh exports a STIX bundle so its findings can be loaded into a SIEM or threat-intel platform.

### Threat model vocabulary

- **Attack surface** — everything an attacker can reach. PhantomMesh deliberately exposes the honeypots and hides everything else.
- **Blast radius** — what an attacker can reach *after* compromising one piece. PhantomMesh keeps it small with network isolation and container limits.
- **Least privilege** — give each component only the permissions it needs (e.g. the Docker socket proxy).
- **Defense in depth** — several independent layers, so one failure isn't fatal.

---

## Part B — Engineering concepts

### Containers and the Docker API

Each honeypot is a **Docker container**: an isolated process with its own filesystem and network, and limits on memory, CPU and number of processes. The API creates and destroys containers by calling the **Docker Engine API** (via the official Go SDK). Normally that means mounting `/var/run/docker.sock`, which is equivalent to root on the host — so PhantomMesh puts a **socket proxy** in between that only allows the calls it needs.

### Docker networks

Containers on the same user-defined bridge network can reach each other by name (Docker's internal DNS). PhantomMesh uses three networks to control who can talk to whom — see [Architecture](02-architecture.md).

### The adapter pattern

Every honeypot logs in its own format. Instead of `if cowrie … else if opencanary …` everywhere, each technology gets an **adapter** implementing one Go interface (`NormalizeEvent`, `ContainerEnv`, `HealthCheck`…). The rest of the system only sees the interface. Adding a new honeypot = one new adapter. This is the Strategy pattern and the Open/Closed principle.

### Publish/subscribe (Redis Pub/Sub)

The pipeline **publishes** messages to a Redis channel; any number of **subscribers** receive them. The producer doesn't know who is listening. PhantomMesh uses this to decouple event processing from the WebSocket hub — and it means several API replicas could share one live feed.

### WebSockets and Server-Sent Events

- **WebSocket** — a long-lived two-way connection; the server pushes messages the instant they happen. Used by the console.
- **SSE** — a simpler one-way HTTP stream (`text/event-stream`). Offered for clients that can't use WebSockets.

Browsers cannot attach an `Authorization` header to either, which is why those two endpoints accept the token as `?token=`.

### JWT (JSON Web Token)

A signed token: `header.payload.signature`, each part base64url-encoded. The server signs `{sub, role, iat, exp}` with an HMAC-SHA256 secret; later it recomputes the signature to verify the token wasn't forged and checks it hasn't expired. No server-side session store is needed. PhantomMesh implements HS256 itself in ~100 lines ([core/auth/jwt.go](../apps/api/core/auth/jwt.go)) and rejects `alg: none`.

### Constant-time comparison

Comparing secrets with `==` can leak timing information (it stops at the first different byte). PhantomMesh hashes both values and compares with `subtle.ConstantTimeCompare`.

### Goroutines and `context`

Go's goroutines are cheap threads. The pipeline does one synchronous write and pushes the rest (graph, counters, enrichment) into goroutines so ingestion stays fast. Every goroutine gets a `context.WithTimeout`, so nothing can hang forever, and the root context is cancelled on shutdown so all background loops stop cleanly.

### Reconciliation loops

A background loop that repeatedly compares **desired state** (the database says "active") with **actual state** (Docker says "exited") and fixes the difference. Kubernetes controllers work the same way. PhantomMesh's lifecycle monitor runs every 30 s.

### Idempotent migrations

`infra/postgres/init.sql` only runs when the Postgres volume is first created. To change the schema of an existing database, the API runs numbered, idempotent migrations at startup, recorded in a `schema_migrations` table and protected by a Postgres advisory lock so two API instances can't apply them at once.

### Race conditions and atomic claims

When two events from one attacker arrive at the same instant, both may look up "is there a session?", both see "no", and both create one. PhantomMesh avoids this with Redis `SETNX` ("set if not exists"): only one request can claim the key; the other reuses the winner's session. The same idea (uniqueness constraints) prevents duplicate nodes in Neo4j.

---

Next: [Architecture →](02-architecture.md)
