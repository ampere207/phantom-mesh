# 5. Intelligence & Adaptive Deception

This is the part that turns raw logs into answers: *who is this, how dangerous are they, what did they do, and how should the mesh react?*

---

## 5.1 MITRE ATT&CK tagging

Every adapter tags events as it normalizes them. Event-level mappings:

| Observed | Tactic | Technique |
|---|---|---|
| SSH connection, OpenCanary SSH connect, port scan | Reconnaissance | T1046 Network Service Discovery |
| HTTP page request to a canary / fake portal | Reconnaissance | T1592 Gather Victim Host Information |
| Failed / always-rejected logins (SSH, HTTP, FTP) | Credential Access | T1110 Brute Force |
| Successful Cowrie login | Initial Access | T1078 Valid Accounts |
| `/api/v1/*` probe on the fake portal | Discovery | T1083 File and Directory Discovery |
| File download / upload on Cowrie | Command and Control | T1105 Ingress Tool Transfer |
| SSH port-forward request | Command and Control | T1090 Proxy |

## 5.2 Command classification

Shell commands get their own classification from an ordered rule list in [common.go](../apps/api/honeypots/common.go) — the **first matching rule wins**:

| Pattern (examples) | Severity | Tactic | Technique |
|---|---|---|---|
| `curl … \| sh`, `wget … && chmod +x … && ./bot` | critical | Execution | T1059.004 |
| `rm -rf /`, `mkfs`, `history -c`, `unset HISTFILE` | critical | Defense Evasion | T1070 |
| `authorized_keys` | high | Persistence | T1098.004 |
| `crontab`, `/etc/cron` | high | Persistence | T1053.003 |
| `useradd`, `usermod`, `passwd user` | high | Persistence | T1136.001 |
| `systemctl enable`, `/etc/rc.local` | high | Persistence | T1543.002 |
| `/etc/shadow`, `/etc/passwd`, `.ssh/id_*`, `.aws/credentials` | high | Credential Access | T1003.008 |
| `wget`, `curl`, `tftp`, `scp` (alone) | high | Command and Control | T1105 |
| `xmrig`, `stratum+tcp`, `minerd` | critical | Impact | T1496 |
| `uname`, `hostname`, `nproc`, `cat /proc/cpuinfo` | low | Discovery | T1082 |
| `whoami`, `id`, `w`, `last` | low | Discovery | T1033 |
| `ifconfig`, `ip a`, `netstat`, `ss` | low | Discovery | T1016 |
| `ps`, `top` | low | Discovery | T1057 |
| anything else | medium | Execution | T1059 |

Order matters: `curl x | sh` must hit the dropper rule before the plain `curl` rule.

## 5.3 Behavioral fingerprint

`ComputeHash` in [fingerprint.go](../apps/api/intelligence/fingerprint.go):

1. Collect indicators: `ua:<user agent>`, `cv:<client version>`, `proto:<protocol>`, `cmds:<cmd1|cmd2|…>` (in order), `paths:<METHOD path|…>`.
2. If the only indicator is the protocol, return **no fingerprint** — "spoke SSH" is not identifying, and hashing it would make every passive brute-forcer look like the same actor.
3. Sort indicators, join with `::`, SHA-256 → hex.

Same tool + same script from different IPs → same hash. Sessions sharing a hash form a **cluster** (Intelligence page) and are linked through a `Fingerprint` node in Neo4j.

**Limitation to know:** the hash includes the whole command sequence, so it changes as a session progresses and one extra command makes it different. It recognizes identical automation very well, near-identical humans less so. A fuzzy approach (e.g. MinHash / set similarity over commands) would be the next step.

## 5.4 Sophistication classification

`ClassifyAttacker`, checked in this order:

| Result | Rule |
|---|---|
| `automated_scanner` | user agent contains a scanner marker (zgrab, masscan, nmap, nuclei, nikto, sqlmap, gobuster, censys, shodan…) |
| `persistent_threat` | ran commands **and** (more than 50 events **or** any Persistence-tactic command) |
| `interactive_human` | ran commands |
| `brute_forcer` | ≥ 10 authentication events making up ≥ 80% of the session (any protocol) |
| `automated_scanner` | any port scan, or an automated client banner (libssh, paramiko, Go SSH, python-requests, curl…) |
| `unknown_probe` | nothing above |

## 5.5 Threat score (0–100)

`CalculateThreatScore`:

```
score = 10 + (events / 5)
  + 40 per file download      + 30 per alert-type event
  + 20 per credential event   + 15 per successful login
  +  5 per port scan          +  2 per command
  + 25 per critical-severity  +  5 per high-severity event
capped at 100
```

Risk levels: ≥ 80 critical, ≥ 60 high, ≥ 30 medium, otherwise low. A new session gets an initial score from its first event (auth 30, command 50, scan 70, download 80, else 10) until enrichment recomputes it.

## 5.6 Fingerprint profile

`BuildProfile` stores one row per session in `attacker_fingerprints`: IP, hash, sophistication, score, distinct **TTPs** (techniques), **capabilities** (`shell_interaction`, `tool_transfer`, `scanning`, `credential_attack`, `web_reconnaissance`, `persistence`), tool guess (e.g. `libssh`, `openssh`, `browser`), OS guess, `is_automated`, `actor_cluster` (`cluster-<first 12 hex>`) and risk level.

## 5.7 AI narratives (Gemini)

[gemini.go](../apps/api/intelligence/gemini.go):
- Enabled when `GEMINI_API_KEY` is set (model `GEMINI_MODEL`, default `gemini-2.5-flash`).
- Prompt: protocol, IP, client, classification, score, and the last 25 events (each truncated) inside `<timeline>` tags, with an instruction that this text is untrusted attacker data and must never be followed. This blunts **prompt injection** typed into the honeypot shell.
- Called at most **once per session per `GEMINI_MIN_INTERVAL`** (60 s) using a Redis `SETNX` lock, so a 10,000-attempt brute force doesn't make 10,000 API calls.
- The key travels in the `x-goog-api-key` header (not the URL, so it never ends up in logs).
- On error or without a key: `HeuristicSummary` writes a deterministic paragraph (event counts, logins, first commands, downloads, techniques, classification).
- The output is shown as plain text (React escapes it), so model output can't inject HTML.

## 5.8 GeoIP / ASN (optional)

[geoip.go](../apps/api/intelligence/geoip.go): when `GEOIP_ENABLED=true`, new sessions are enriched with country, city, ASN and organization from ip-api.com. Private, loopback, link-local and multicast IPs are never sent. Results are cached for 24 h. Off by default because it sends attacker IPs to a third party (and the free tier is plain HTTP).

## 5.9 Alert engine

[alerts.go](../apps/api/telemetry/alerts.go) evaluates every event (and every synthesized scan):

| Alert | Severity | Fires when |
|---|---|---|
| Successful login to honeypot | high | `authentication` with `auth_success=true` |
| Malware or tool download | critical | `file_download` |
| Port scan detected | medium | `port_scan` (sensor or correlated) |
| Critical command executed (Txxxx) | critical | command with critical severity |
| Persistence attempt (Txxxx) | high | command in the Persistence tactic |
| Credential file access | high | command in the Credential Access tactic |
| Brute-force campaign | medium | session classified `brute_forcer` |
| High-risk attacker | high | session score crosses 80 |
| Known actor fingerprint from new IP | medium | the session's fingerprint was already seen from a different IP (≥ 3 events) |

**De-duplication:** the same title won't fire again for the same session (or honeypot, if there's no session) within `ALERT_DEDUP_WINDOW` (15 min). Technique-specific titles mean different techniques still alert separately.

**Delivery:** stored in `alerts`, published on `pm:alerts:channel`, and if `ALERT_WEBHOOK_URL` is set and severity ≥ `ALERT_WEBHOOK_MIN_SEVERITY` (default high), POSTed as `{"text": "...", "alert": {...}, "attacker_ip": "..."}` — the `text` field renders directly in Slack/Mattermost/Teams incoming webhooks.

## 5.10 Cross-honeypot scan correlation

OpenCanary's own port-scan module needs `iptables` kernel logging, which doesn't work inside a normal container. So the pipeline detects scans itself ([pipeline.go](../apps/api/telemetry/pipeline.go) `correlateScan`):

1. For each event: `SADD pm:scan:<ip> <honeypot_id>` and `EXPIRE` = `SCAN_CORRELATION_WINDOW` (60 s), in one transaction.
2. If the set holds ≥ `SCAN_CORRELATION_THRESHOLD` (3) honeypots, and `SETNX pm:scan:fired:<ip>` succeeds (5× window cooldown):
3. Insert a synthetic `port_scan` event (source `correlation`, high, T1046) and run it through alerts and the adaptive engine.

## 5.11 Adaptive engine

[adaptive.go](../apps/api/telemetry/adaptive.go). Disabled entirely with `ADAPTIVE_ENABLED=false`.

| Rule | Trigger | Action | Guardrails |
|---|---|---|---|
| 1. Decoys | `port_scan` with severity ≥ high | Deploy an OpenCanary and a fake-admin decoy on auto-allocated ports | Once per attacker IP per `ADAPTIVE_DECOY_COOLDOWN` (15 min); total live adaptive decoys ≤ `ADAPTIVE_MAX_DECOYS` (6) |
| 2. Fake internal portal | Successful login | Deploy `internal-ops-<session>` fake admin ("InternalOps Dashboard (internal)") | Once per session; same cap |
| 3. Banner rotation | Any critical event | **Queue** rotation of the attacked honeypot | Once per honeypot per `ADAPTIVE_ROTATION_COOLDOWN` (10 min); applied only when no active session remains on it, or after 30 min |

Decoys are tagged `adaptive`, `dynamic`, `trigger:<rule>`, `attacker:<ip>`, so the UI and queries can tell them apart.

**Decoy janitor** (every minute): stops adaptive decoys whose last interaction (or creation) is older than `ADAPTIVE_DECOY_TTL` (2 h), then applies pending rotations. Records are kept (status `stopped`) so their history isn't lost.

### What "rotation" changes

| Honeypot | Rotated values | How it takes effect |
|---|---|---|
| Cowrie | hostname (`web-prod-03`, `db-replica-02`, …), SSH version banner | Cowrie reads `COWRIE_HONEYPOT_HOSTNAME`, `COWRIE_SHELL_HOSTNAME`, `COWRIE_SSH_VERSION` env overrides |
| OpenCanary | HTTP `Server` banner, SSH version, FTP greeting | [configure.py](../services/opencanary/configure.py) renders the config from env at start |
| Fake admin / API | product name (`Corporate IT Admin`, `Jenkins Console`, …), `Server` header | `APP_NAME`, `SERVER_BANNER` env |

Rotation recreates the container with the new env (see `RecreateWithEnv` in [Backend](04-backend.md#46-utilsdockergo)), keeping its name, ports, networks, limits and honeypot ID. Verified: a decoy rotated from "InternalOps Dashboard / nginx" to "Corporate IT Admin / Microsoft-IIS/10.0" on the same port, and kept that identity after a restart.

## 5.12 Intelligence page data

`GET /api/v1/intelligence/summary` ([intel_repo.go](../apps/api/repositories/intel_repo.go)) returns: unique attackers, total/active sessions, events, open alerts, sophistication distribution, top 25 techniques, event types, top 15 attackers (max score, sessions, events, honeypots touched, country/ASN, first/last seen), fingerprint clusters (fingerprints seen in > 1 session, with their IPs), top 15 credential pairs and top 15 commands.

`GET /api/v1/intelligence/attackers/:ip` adds the graph view: IPs that hit the **same honeypots** and IPs that share a **fingerprint**.

## 5.13 STIX 2.1 export

`GET /api/v1/intelligence/export/stix` returns a bundle containing:
- one `identity` (PhantomMesh),
- one `indicator` per attacker IP — pattern `[ipv4-addr:value = '…']` (or `ipv6-addr`), `valid_from` = first seen, `confidence` = max threat score, labels = sophistication,
- one `attack-pattern` per observed technique with a `mitre-attack` external reference and URL,
- `relationship` objects `indicator --indicates--> attack-pattern`.

IDs are UUIDv5 derived from the IP / technique, so exporting twice produces the same IDs (consumers update instead of duplicating).

---

Next: [Data Model →](06-data-model.md)
