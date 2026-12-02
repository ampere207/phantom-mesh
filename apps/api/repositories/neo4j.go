package repositories

import (
	"context"
	"fmt"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/phantommesh/api/core/config"
)

// Neo4jClient wraps the Neo4j driver.
type Neo4jClient struct {
	driver neo4j.DriverWithContext
}

// NewNeo4jClient creates a new Neo4j driver connection.
func NewNeo4jClient(ctx context.Context, cfg *config.Neo4jConfig) (*Neo4jClient, error) {
	driver, err := neo4j.NewDriverWithContext(
		cfg.URI,
		neo4j.BasicAuth(cfg.Username, cfg.Password, ""),
	)
	if err != nil {
		return nil, fmt.Errorf("creating neo4j driver: %w", err)
	}

	if err := driver.VerifyConnectivity(ctx); err != nil {
		_ = driver.Close(ctx)
		return nil, fmt.Errorf("verifying neo4j connectivity: %w", err)
	}

	return &Neo4jClient{driver: driver}, nil
}

// Driver returns the underlying Neo4j driver.
func (c *Neo4jClient) Driver() neo4j.DriverWithContext {
	return c.driver
}

// Session opens a new Neo4j session for the given database.
func (c *Neo4jClient) Session(ctx context.Context) neo4j.SessionWithContext {
	return c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
}

// Close gracefully shuts down the driver.
func (c *Neo4jClient) Close(ctx context.Context) error {
	return c.driver.Close(ctx)
}

// MergeAttackerNode creates or updates an attacker node in the behavioral graph.
func (c *Neo4jClient) MergeAttackerNode(ctx context.Context, ip, sessionID string) error {
	session := c.Session(ctx)
	defer session.Close(ctx)

	_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
			MERGE (a:Attacker {ip: $ip})
			ON CREATE SET a.first_seen = timestamp(), a.session_count = 1
			ON MATCH SET a.last_seen = timestamp(), a.session_count = a.session_count + 1
			WITH a
			MERGE (s:Session {id: $session_id})
			ON CREATE SET s.created_at = timestamp(), s.ip = $ip
			MERGE (a)-[:INITIATED]->(s)
		`
		_, err := tx.Run(ctx, query, map[string]any{
			"ip":         ip,
			"session_id": sessionID,
		})
		return nil, err
	})
	return err
}

// MergeHoneypotNode creates or updates a honeypot node in the behavioral graph.
func (c *Neo4jClient) MergeHoneypotNode(ctx context.Context, honeypotID, name, hpType string) error {
	session := c.Session(ctx)
	defer session.Close(ctx)

	_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
			MERGE (h:Honeypot {id: $honeypot_id})
			ON CREATE SET h.name = $name, h.type = $type, h.created_at = timestamp()
			ON MATCH SET h.name = $name, h.type = $type
		`
		_, err := tx.Run(ctx, query, map[string]any{
			"honeypot_id": honeypotID,
			"name":        name,
			"type":        hpType,
		})
		return nil, err
	})
	return err
}

// RecordInteraction creates an ATTACKED edge between a session and a honeypot.
func (c *Neo4jClient) RecordInteraction(ctx context.Context, sessionID, honeypotID, eventType string) error {
	session := c.Session(ctx)
	defer session.Close(ctx)

	_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
			MERGE (s:Session {id: $session_id})
			MERGE (h:Honeypot {id: $honeypot_id})
			MERGE (s)-[r:ATTACKED {event_type: $event_type}]->(h)
			ON CREATE SET r.count = 1, r.first_at = timestamp()
			ON MATCH SET r.count = r.count + 1, r.last_at = timestamp()
		`
		_, err := tx.Run(ctx, query, map[string]any{
			"session_id":  sessionID,
			"honeypot_id": honeypotID,
			"event_type":  eventType,
		})
		return nil, err
	})
	return err
}

// GetAttackPath retrieves the traversal path for a specific session.
func (c *Neo4jClient) GetAttackPath(ctx context.Context, sessionID string) ([]map[string]any, error) {
	session := c.Session(ctx)
	defer session.Close(ctx)

	result, err := session.ExecuteRead(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
			MATCH p = (a:Attacker)-[:INITIATED]->(s:Session {id: $session_id})-[r:ATTACKED]->(h:Honeypot)
			RETURN a.ip as attacker_ip, h.name as honeypot_name, r.event_type as interaction, r.count as count
			ORDER BY r.first_at ASC
		`
		res, err := tx.Run(ctx, query, map[string]any{"session_id": sessionID})
		if err != nil {
			return nil, err
		}
		paths := []map[string]any{}
		for res.Next(ctx) {
			paths = append(paths, res.Record().AsMap())
		}
		return paths, res.Err()
	})
	if err != nil {
		return nil, err
	}
	return result.([]map[string]any), nil
}

// GetRelatedAttackers finds other attackers who interacted with the same honeypots.
func (c *Neo4jClient) GetRelatedAttackers(ctx context.Context, ip string) ([]string, error) {
	session := c.Session(ctx)
	defer session.Close(ctx)

	result, err := session.ExecuteRead(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
			MATCH (a1:Attacker {ip: $ip})-[:INITIATED]->(:Session)-[:ATTACKED]->(h:Honeypot)
			MATCH (a2:Attacker)-[:INITIATED]->(:Session)-[:ATTACKED]->(h)
			WHERE a1 <> a2
			RETURN DISTINCT a2.ip as related_ip
		`
		res, err := tx.Run(ctx, query, map[string]any{"ip": ip})
		if err != nil {
			return nil, err
		}
		related := []string{}
		for res.Next(ctx) {
			if val, ok := res.Record().Get("related_ip"); ok {
				if s, ok := val.(string); ok {
					related = append(related, s)
				}
			}
		}
		return related, res.Err()
	})
	if err != nil {
		return nil, err
	}
	return result.([]string), nil
}

// LinkFingerprint attaches a session to its behavioral fingerprint node. Sessions
// sharing a fingerprint node are very likely the same tool or operator.
func (c *Neo4jClient) LinkFingerprint(ctx context.Context, sessionID, fingerprint, sophistication string) error {
	session := c.Session(ctx)
	defer session.Close(ctx)

	_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
			MERGE (f:Fingerprint {hash: $hash})
			ON CREATE SET f.first_seen = timestamp()
			SET f.sophistication = $sophistication, f.last_seen = timestamp()
			MERGE (s:Session {id: $session_id})
			WITH f, s
			OPTIONAL MATCH (s)-[old:EXHIBITS]->(other:Fingerprint)
			WHERE other.hash <> $hash
			DELETE old
			MERGE (s)-[:EXHIBITS]->(f)
		`
		_, err := tx.Run(ctx, query, map[string]any{
			"session_id":     sessionID,
			"hash":           fingerprint,
			"sophistication": sophistication,
		})
		return nil, err
	})
	return err
}

// GetFingerprintSiblings returns other attacker IPs whose sessions share a fingerprint with this IP.
func (c *Neo4jClient) GetFingerprintSiblings(ctx context.Context, ip string) ([]string, error) {
	session := c.Session(ctx)
	defer session.Close(ctx)

	result, err := session.ExecuteRead(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		query := `
			MATCH (a1:Attacker {ip: $ip})-[:INITIATED]->(:Session)-[:EXHIBITS]->(f:Fingerprint)
			MATCH (a2:Attacker)-[:INITIATED]->(:Session)-[:EXHIBITS]->(f)
			WHERE a1 <> a2
			RETURN DISTINCT a2.ip AS related_ip
		`
		res, err := tx.Run(ctx, query, map[string]any{"ip": ip})
		if err != nil {
			return nil, err
		}
		related := []string{}
		for res.Next(ctx) {
			if val, ok := res.Record().Get("related_ip"); ok {
				if s, ok := val.(string); ok {
					related = append(related, s)
				}
			}
		}
		return related, res.Err()
	})
	if err != nil {
		return nil, err
	}
	return result.([]string), nil
}

// EnsureSchema creates the uniqueness constraints the graph relies on. Without
// them, concurrent MERGEs for the same session or attacker can create duplicate
// nodes. Idempotent; called at startup.
func (c *Neo4jClient) EnsureSchema(ctx context.Context) error {
	statements := []string{
		"CREATE CONSTRAINT attacker_ip IF NOT EXISTS FOR (a:Attacker) REQUIRE a.ip IS UNIQUE",
		"CREATE CONSTRAINT session_id IF NOT EXISTS FOR (s:Session) REQUIRE s.id IS UNIQUE",
		"CREATE CONSTRAINT honeypot_id IF NOT EXISTS FOR (h:Honeypot) REQUIRE h.id IS UNIQUE",
		"CREATE CONSTRAINT fingerprint_hash IF NOT EXISTS FOR (f:Fingerprint) REQUIRE f.hash IS UNIQUE",
	}
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	var firstErr error
	for _, stmt := range statements {
		if _, err := session.Run(ctx, stmt, nil); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", stmt, err)
		}
	}
	return firstErr
}
