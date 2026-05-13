package repositories

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/phantommesh/api/models"
)

// SessionRepository handles all database operations for attacker sessions.
type SessionRepository struct {
	pool *pgxpool.Pool
}

func NewSessionRepository(pool *pgxpool.Pool) *SessionRepository {
	return &SessionRepository{pool: pool}
}

func (r *SessionRepository) Create(ctx context.Context, s *models.Session) error {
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
	query := `
		SELECT id, honeypot_id, attacker_ip, attacker_port, protocol, status,
			username, password, client_version, user_agent,
			geo_country, geo_city, asn, asn_org, threat_score,
			fingerprint, sophistication, behavioral_summary,
			tags, event_count, started_at, last_activity_at, closed_at, duration_seconds
		FROM sessions WHERE id = $1
	`
	return scanSession(r.pool.QueryRow(ctx, query, id))
}

func (r *SessionRepository) ListActive(ctx context.Context) ([]*models.Session, error) {
	query := `
		SELECT id, honeypot_id, attacker_ip, attacker_port, protocol, status,
			username, password, client_version, user_agent,
			geo_country, geo_city, asn, asn_org, threat_score,
			fingerprint, sophistication, behavioral_summary,
			tags, event_count, started_at, last_activity_at, closed_at, duration_seconds
		FROM sessions WHERE status = 'active' ORDER BY started_at DESC
	`
	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("listing active sessions: %w", err)
	}
	defer rows.Close()

	var sessions []*models.Session
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

func (r *SessionRepository) ListByHoneypot(ctx context.Context, honeypotID uuid.UUID, limit int) ([]*models.Session, error) {
	query := `
		SELECT id, honeypot_id, attacker_ip, attacker_port, protocol, status,
			username, password, client_version, user_agent,
			geo_country, geo_city, asn, asn_org, threat_score,
			fingerprint, sophistication, behavioral_summary,
			tags, event_count, started_at, last_activity_at, closed_at, duration_seconds
		FROM sessions WHERE honeypot_id = $1 ORDER BY started_at DESC LIMIT $2
	`
	rows, err := r.pool.Query(ctx, query, honeypotID, limit)
	if err != nil {
		return nil, fmt.Errorf("listing sessions by honeypot: %w", err)
	}
	defer rows.Close()

	var sessions []*models.Session
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

func (r *SessionRepository) Close(ctx context.Context, id uuid.UUID) error {
	now := time.Now().UTC()
	query := `
		UPDATE sessions
		SET status = 'closed', closed_at = $1,
		    duration_seconds = EXTRACT(EPOCH FROM ($1 - started_at))::bigint,
		    last_activity_at = $1
		WHERE id = $2
	`
	_, err := r.pool.Exec(ctx, query, now, id)
	return err
}

func (r *SessionRepository) UpdateActivity(ctx context.Context, s *models.Session) error {
	tagsJSON, _ := json.Marshal(s.Tags)
	query := `
		UPDATE sessions 
		SET last_activity_at = $1, 
		    event_count = event_count + 1,
			threat_score = $2,
			fingerprint = $3,
			sophistication = $4,
			behavioral_summary = $5,
			tags = $6
		WHERE id = $7
	`
	_, err := r.pool.Exec(ctx, query,
		time.Now().UTC(), s.ThreatScore, s.Fingerprint, s.Sophistication, s.BehavioralSummary, tagsJSON, s.ID,
	)
	return err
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
		return nil, fmt.Errorf("scanning session: %w", err)
	}
	if tagsJSON != nil {
		_ = json.Unmarshal(tagsJSON, &s.Tags)
	}
	return s, nil
}
