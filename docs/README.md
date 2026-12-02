# PhantomMesh — The Complete Guide

This folder explains PhantomMesh from zero. Read it in order and you will understand **what the project does, why it is built this way, how every part works, and how to talk about it in an interview** — without opening the code. Every claim here matches the code in this repository; file links point to where each thing lives.

---

## The one-paragraph version

PhantomMesh is a **cyber deception platform**. It runs fake services (honeypots) — a fake SSH server, a fake multi-protocol server and a fake admin login page — as isolated Docker containers. No legitimate user should ever touch them, so anything that does is suspicious by definition. Each honeypot reports every connection, login attempt, command and download to a Go API. The API turns those raw logs into one standard event format, tags them with MITRE ATT&CK techniques, groups them into attacker **sessions**, **fingerprints** and **scores** the attacker, raises **alerts**, writes everything to Postgres, Neo4j and Redis, and **changes the deception network while the attack is happening** (new decoys, new banners). A Next.js console shows it all live.

```mermaid
flowchart LR
    X(("🕵️ Attacker")) --> H["🍯 Honeypots<br/>(Docker containers)"]
    H -- "telemetry + ingest token" --> API["⚙️ Go API<br/>normalize · session · fingerprint<br/>alert · adapt"]
    API --> DB[("Postgres · Neo4j · Redis")]
    API -- "WebSocket / REST + JWT" --> UI["🖥️ Next.js console"]
    API -. "Docker (via socket proxy)" .-> H
```

---

## Reading order

| # | Document | What you will learn | Time |
|---|---|---|---|
| 1 | [Concepts](01-concepts.md) | The security and engineering ideas the project is built on (honeypots, ATT&CK, fingerprinting, JWT, pub/sub, STIX…) | 20 min |
| 2 | [Architecture](02-architecture.md) | Every component, the three networks, startup sequence, background workers | 25 min |
| 3 | [Life of an Attack](03-attack-lifecycle.md) | One attack followed step by step through the whole system | 20 min |
| 4 | [Backend Code Tour](04-backend.md) | The Go API package by package, with the important functions | 40 min |
| 5 | [Intelligence & Adaptive Deception](05-intelligence.md) | Fingerprints, classification, scoring, alerts, Gemini, scan correlation, adaptive rules, STIX | 30 min |
| 6 | [Data Model](06-data-model.md) | Postgres tables and migrations, the Neo4j graph, every Redis key | 20 min |
| 7 | [Honeypots](07-honeypots.md) | Cowrie, OpenCanary and the fake admin service; forwarders; event mappings | 20 min |
| 8 | [Frontend](08-frontend.md) | Console pages, login flow, live updates | 15 min |
| 9 | [Security](09-security.md) | Threat model, every hardening measure, what is still a risk | 20 min |
| 10 | [Operations](10-operations.md) | Setup, configuration, running, testing, troubleshooting | 15 min |
| 11 | [Interview Prep](11-interview-prep.md) | Pitches, 40+ questions with answers, trade-offs, honest limitations | 45 min |

**Short on time?** Read 1 → 3 → 11. That gives you the concepts, the full flow, and the answers.

---

## Mental model in five sentences

1. **Bait:** honeypot containers sit on a dedicated "deception" network and log everything attackers do.
2. **Transport:** a small forwarder inside each honeypot POSTs every log line to `POST /api/v1/telemetry/ingest` with a shared secret.
3. **Brain:** the API's *pipeline* normalizes the event (adapter pattern), attaches it to a session, stores it, and asynchronously fingerprints, scores, summarizes and alerts.
4. **Reflex:** the *adaptive engine* reacts — a port scan spawns decoys, a successful login exposes a fake internal portal, a malware download queues a banner rotation.
5. **Eyes:** Redis Pub/Sub fans every change out to a WebSocket hub, so the console updates instantly.

## Glossary

| Term | Meaning in this project |
|---|---|
| **Honeypot / decoy / sensor** | A fake service. "Core" sensors are started by docker compose; "decoys" are created by the API at runtime. |
| **Event** | One normalized thing an attacker did (`telemetry_events` row). |
| **Session** | All events from one attacker IP against one honeypot, until 30 minutes of inactivity. |
| **Adapter** | Go code that knows one honeypot technology: its image, env vars, and how to parse its logs. |
| **Fingerprint** | SHA-256 of an attacker's behavior, used to recognize the same tool/operator across IPs. |
| **Sophistication** | Classification: `automated_scanner`, `brute_forcer`, `interactive_human`, `persistent_threat`, `unknown_probe`. |
| **Threat score** | 0–100 risk number per session. |
| **Ingest token** | Shared secret honeypots must send; stops anyone else from injecting fake telemetry. |
| **Static honeypot** | A compose-managed sensor; the API registers it at startup and will not delete it. |
| **Banner rotation** | Recreating a honeypot container with a new hostname / version string / product name. |
