package repositories

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/phantommesh/api/models"
)

// ErrNotFound is returned when a requested row does not exist.
var ErrNotFound = errors.New("not found")

// SessionRepository handles all database operations for attacker sessions.
type SessionRepository struct {
	pool *pgxpool.Pool
}

func NewSessionRepository(pool *pgxpool.Pool) *SessionRepository {
	return &SessionRepository{pool: pool}
}

const sessionColumns = `
	id, honeypot_id, attacker_ip, attacker_port, protocol, status,
	username, password, client_version, user_agent,
	geo_country, geo_city, asn, asn_org, threat_score,
	fingerprint, sophistication, behavioral_summary,
	tags, event_count, started_at, last_activity_at, closed_at, duration_seconds`

func (r *SessionRepository) Create(ctx context.Context, s *models.Session) error {
	if s.Tags == nil {
		s.Tags = []string{}
	}
	tagsJSON, _ := json.Marshal(s.Tags)
	now := time.Now().UTC()
	s.StartedAt = now
	s.LastActivityAt = now

	query := `
		INSERT INTO sessions (
			id, honeypot_id, attacker_ip, attacker_port, protocol, status,
			username, password, client_version, user_agent,
			geo_country, geo_city, asn, asn_org, threat_score,
			fingerprint, sophistication, behavioral_summary,
			tags, started_at, last_activity_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
		)
	`
	_, err := r.pool.Exec(ctx, query,
		s.ID, s.HoneypotID, s.AttackerIP, s.AttackerPort, s.Protocol, s.Status,
		s.Username, s.Password, s.ClientVersion, s.UserAgent,
		s.GeoCountry, s.GeoCity, s.ASN, s.ASNOrg, s.ThreatScore,
		s.Fingerprint, s.Sophistication, s.BehavioralSummary,
		tagsJSON, s.StartedAt, s.LastActivityAt,
	)
	return err
}

func (r *SessionRepository) GetByID(ctx context.Context, id uuid.UUID) (*models.Session, error) {
	query := `SELECT ` + sessionColumns + ` FROM sessions WHERE id = $1`
	return scanSession(r.pool.QueryRow(ctx, query, id))
}

func (r *SessionRepository) ListActive(ctx context.Context) ([]*models.Session, error) {
	query := `SELECT ` + sessionColumns + ` FROM sessions WHERE status = 'active' ORDER BY started_at DESC`
	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("listing active sessions: %w", err)
	}
	return scanSessions(rows)
}

// ListRecent returns the most recently active sessions regardless of status.
func (r *SessionRepository) ListRecent(ctx context.Context, limit int) ([]*models.Session, error) {
	query := `SELECT ` + sessionColumns + ` FROM sessions ORDER BY last_activity_at DESC LIMIT $1`
	rows, err := r.pool.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("listing recent sessions: %w", err)
	}
	return scanSessions(rows)
}

func (r *SessionRepository) ListByHoneypot(ctx context.Context, honeypotID uuid.UUID, limit int) ([]*models.Session, error) {
	query := `SELECT ` + sessionColumns + ` FROM sessions WHERE honeypot_id = $1 ORDER BY started_at DESC LIMIT $2`
	rows, err := r.pool.Query(ctx, query, honeypotID, limit)
	if err != nil {
		return nil, fmt.Errorf("listing sessions by honeypot: %w", err)
	}
	return scanSessions(rows)
}

// ListByIP returns sessions started by one attacker IP, newest first.
func (r *SessionRepository) ListByIP(ctx context.Context, ip string, limit int) ([]*models.Session, error) {
	query := `SELECT ` + sessionColumns + ` FROM sessions WHERE attacker_ip = $1 ORDER BY started_at DESC LIMIT $2`
	rows, err := r.pool.Query(ctx, query, ip, limit)
	if err != nil {
		return nil, fmt.Errorf("listing sessions by ip: %w", err)
	}
	return scanSessions(rows)
}

func (r *SessionRepository) Close(ctx context.Context, id uuid.UUID) error {
	now := time.Now().UTC()
	query := `
		UPDATE sessions
		SET status = 'closed', closed_at = $1,
		    duration_seconds = EXTRACT(EPOCH FROM ($1 - started_at))::bigint
		WHERE id = $2 AND status <> 'closed'
	`
	_, err := r.pool.Exec(ctx, query, now, id)
	return err
}

// CloseIdle closes every active session with no activity since idle ago and
// returns the sessions it closed.
func (r *SessionRepository) CloseIdle(ctx context.Context, idle time.Duration) ([]*models.Session, error) {
	cutoff := time.Now().UTC().Add(-idle)
	query := `
		UPDATE sessions
		SET status = 'closed', closed_at = last_activity_at,
		    duration_seconds = EXTRACT(EPOCH FROM (last_activity_at - started_at))::bigint
		WHERE status = 'active' AND last_activity_at < $1
		RETURNING ` + sessionColumns
	rows, err := r.pool.Query(ctx, query, cutoff)
	if err != nil {
		return nil, fmt.Errorf("closing idle sessions: %w", err)
	}
	return scanSessions(rows)
}

// TouchActivity records one more event on the session. It is the only place
// event_count is incremented, so every event is counted exactly once.
func (r *SessionRepository) TouchActivity(ctx context.Context, id uuid.UUID) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE sessions SET last_activity_at = $1, event_count = event_count + 1 WHERE id = $2`,
		time.Now().UTC(), id,
	)
	return err
}

// UpdateIdentity fills client identity fields the first time they are observed.
func (r *SessionRepository) UpdateIdentity(ctx context.Context, id uuid.UUID, userAgent, clientVersion, username, password string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE sessions SET
			user_agent     = CASE WHEN $1 <> '' THEN $1 ELSE user_agent END,
			client_version = CASE WHEN $2 <> '' THEN $2 ELSE client_version END,
			username       = CASE WHEN $3 <> '' THEN $3 ELSE username END,
			password       = CASE WHEN $4 <> '' THEN $4 ELSE password END
		WHERE id = $5`,
		userAgent, clientVersion, username, password, id,
	)
	return err
}

// UpdateIntelligence persists fingerprinting and enrichment results. It never
// touches event_count or activity timestamps.
func (r *SessionRepository) UpdateIntelligence(ctx context.Context, s *models.Session) error {
	if s.Tags == nil {
		s.Tags = []string{}
	}
	tagsJSON, _ := json.Marshal(s.Tags)
	_, err := r.pool.Exec(ctx, `
		UPDATE sessions SET
			threat_score = $1, fingerprint = $2, sophistication = $3,
			behavioral_summary = $4, tags = $5
		WHERE id = $6`,
		s.ThreatScore, s.Fingerprint, s.Sophistication, s.BehavioralSummary, tagsJSON, s.ID,
	)
	return err
}

// UpdateGeo stores GeoIP / ASN enrichment.
func (r *SessionRepository) UpdateGeo(ctx context.Context, id uuid.UUID, country, city, asn, asnOrg string) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE sessions SET geo_country = $1, geo_city = $2, asn = $3, asn_org = $4 WHERE id = $5`,
		country, city, asn, asnOrg, id,
	)
	return err
}

func scanSessions(rows pgx.Rows) ([]*models.Session, error) {
	defer rows.Close()
	sessions := []*models.Session{}
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

func scanSession(row pgx.Row) (*models.Session, error) {
	s := &models.Session{}
	var tagsJSON []byte
	err := row.Scan(
		&s.ID, &s.HoneypotID, &s.AttackerIP, &s.AttackerPort, &s.Protocol, &s.Status,
		&s.Username, &s.Password, &s.ClientVersion, &s.UserAgent,
		&s.GeoCountry, &s.GeoCity, &s.ASN, &s.ASNOrg, &s.ThreatScore,
		&s.Fingerprint, &s.Sophistication, &s.BehavioralSummary,
		&tagsJSON, &s.EventCount, &s.StartedAt, &s.LastActivityAt, &s.ClosedAt, &s.Duration,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scanning session: %w", err)
	}
	if tagsJSON != nil {
		_ = json.Unmarshal(tagsJSON, &s.Tags)
	}
	if s.Tags == nil {
		s.Tags = []string{}
	}
	return s, nil
}

// CountActiveByHoneypot returns how many attacker sessions on a honeypot are still open.
func (r *SessionRepository) CountActiveByHoneypot(ctx context.Context, honeypotID uuid.UUID) (int, error) {
	var n int
	err := r.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM sessions WHERE honeypot_id = $1 AND status = 'active'`, honeypotID).Scan(&n)
	return n, err
}
