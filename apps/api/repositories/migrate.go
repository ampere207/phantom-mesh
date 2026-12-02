package repositories

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// migration is one forward-only, idempotent schema change.
// infra/postgres/init.sql only runs when the Postgres volume is first created,
// so every schema change after Phase 1 lives here and is applied at API startup.
type migration struct {
	version int
	name    string
	sql     string
}

var migrations = []migration{
	{1, "session intelligence columns", `
		ALTER TABLE sessions ADD COLUMN IF NOT EXISTS fingerprint        VARCHAR(128) NOT NULL DEFAULT '';
		ALTER TABLE sessions ADD COLUMN IF NOT EXISTS sophistication     VARCHAR(64)  NOT NULL DEFAULT '';
		ALTER TABLE sessions ADD COLUMN IF NOT EXISTS behavioral_summary TEXT         NOT NULL DEFAULT '';
		CREATE INDEX IF NOT EXISTS idx_sessions_fingerprint ON sessions(fingerprint);
		CREATE INDEX IF NOT EXISTS idx_sessions_last_activity ON sessions(last_activity_at);
	`},
	{2, "event auth outcome", `
		ALTER TABLE telemetry_events ADD COLUMN IF NOT EXISTS auth_success BOOLEAN;
		CREATE INDEX IF NOT EXISTS idx_events_mitre_technique ON telemetry_events(mitre_technique);
	`},
	{3, "attacker fingerprint profile", `
		ALTER TABLE attacker_fingerprints ADD COLUMN IF NOT EXISTS attacker_ip    VARCHAR(64)  NOT NULL DEFAULT '';
		ALTER TABLE attacker_fingerprints ADD COLUMN IF NOT EXISTS fingerprint    VARCHAR(128) NOT NULL DEFAULT '';
		ALTER TABLE attacker_fingerprints ADD COLUMN IF NOT EXISTS sophistication VARCHAR(64)  NOT NULL DEFAULT '';
		ALTER TABLE attacker_fingerprints ADD COLUMN IF NOT EXISTS threat_score   INTEGER      NOT NULL DEFAULT 0;
		CREATE INDEX IF NOT EXISTS idx_fingerprints_fingerprint ON attacker_fingerprints(fingerprint);
		CREATE INDEX IF NOT EXISTS idx_fingerprints_attacker_ip ON attacker_fingerprints(attacker_ip);
	`},
	{4, "alert dedup index", `
		CREATE INDEX IF NOT EXISTS idx_alerts_session_title ON alerts(session_id, title, created_at DESC);
	`},
}

// Migrate applies pending migrations inside a transaction guarded by an advisory
// lock, so several API replicas starting together cannot race each other.
func Migrate(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return 0, fmt.Errorf("acquiring connection: %w", err)
	}
	defer conn.Release()

	const lockKey = 727274 // arbitrary, stable advisory lock id for PhantomMesh migrations
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, lockKey); err != nil {
		return 0, fmt.Errorf("taking migration lock: %w", err)
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, lockKey) //nolint:errcheck

	if _, err := conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`); err != nil {
		return 0, fmt.Errorf("creating schema_migrations: %w", err)
	}

	applied := 0
	for _, m := range migrations {
		var exists bool
		if err := conn.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)`, m.version,
		).Scan(&exists); err != nil {
			return applied, fmt.Errorf("checking migration %d: %w", m.version, err)
		}
		if exists {
			continue
		}

		tx, err := conn.Begin(ctx)
		if err != nil {
			return applied, err
		}
		if _, err := tx.Exec(ctx, m.sql); err != nil {
			_ = tx.Rollback(ctx)
			return applied, fmt.Errorf("migration %d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, m.version, m.name,
		); err != nil {
			_ = tx.Rollback(ctx)
			return applied, err
		}
		if err := tx.Commit(ctx); err != nil {
			return applied, err
		}
		applied++
	}
	return applied, nil
}
