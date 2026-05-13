// PhantomMesh Neo4j Graph Schema — Phase 1 Initialization
// Run on Neo4j startup to create constraints and indexes.

// ── Constraints ───────────────────────────────────────────────────────────────

// Attacker node: unique by IP address.
CREATE CONSTRAINT attacker_ip_unique IF NOT EXISTS
FOR (a:Attacker) REQUIRE a.ip IS UNIQUE;

// Honeypot node: unique by platform ID.
CREATE CONSTRAINT honeypot_id_unique IF NOT EXISTS
FOR (h:Honeypot) REQUIRE h.id IS UNIQUE;

// Session node: unique by session ID.
CREATE CONSTRAINT session_id_unique IF NOT EXISTS
FOR (s:Session) REQUIRE s.id IS UNIQUE;

// ── Indexes ───────────────────────────────────────────────────────────────────

// Index attacker nodes by first_seen for temporal queries.
CREATE INDEX attacker_first_seen IF NOT EXISTS
FOR (a:Attacker) ON (a.first_seen);

// Index session nodes by IP for fast attacker lookups.
CREATE INDEX session_ip IF NOT EXISTS
FOR (s:Session) ON (s.ip);

// ── Seed Honeypot Nodes ───────────────────────────────────────────────────────
// Placeholder — real nodes are created by the Go backend on deployment.
// This file serves as documentation for the graph model.

/*
Graph Model:

(:Attacker {ip, first_seen, last_seen, session_count})
    -[:INITIATED]->
(:Session {id, ip, created_at})
    -[:ATTACKED {event_type, count, first_at, last_at}]->
(:Honeypot {id, name, type, created_at})

Example queries:

// Find all attackers that hit more than 2 honeypots:
MATCH (a:Attacker)-[:INITIATED]->(s:Session)-[:ATTACKED]->(h:Honeypot)
WITH a, COUNT(DISTINCT h) as honeypot_count
WHERE honeypot_count > 2
RETURN a.ip, honeypot_count;

// Find lateral movement patterns (attacker hitting multiple honeypots):
MATCH (a:Attacker)-[:INITIATED]->(s:Session)-[:ATTACKED]->(h:Honeypot)
WITH a, COLLECT(DISTINCT h.type) as types, COUNT(s) as sessions
WHERE SIZE(types) > 1
RETURN a.ip, types, sessions ORDER BY sessions DESC;

// Top attacking IPs in the last 24 hours:
MATCH (a:Attacker)-[:INITIATED]->(s:Session)
WHERE s.created_at > (timestamp() - 86400000)
RETURN a.ip, COUNT(s) as sessions ORDER BY sessions DESC LIMIT 20;
*/
