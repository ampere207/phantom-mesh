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

// EventRepository handles telemetry event storage.
type EventRepository struct {
	pool *pgxpool.Pool
}

func NewEventRepository(pool *pgxpool.Pool) *EventRepository {
	return &EventRepository{pool: pool}
}

const eventColumns = `
	id, COALESCE(session_id, '00000000-0000-0000-0000-000000000000'::uuid), honeypot_id,
	source, event_type, severity, attacker_ip, protocol, payload, command, username, password,
	file_path, http_method, http_path, user_agent, mitre_tactic, mitre_technique,
	auth_success, raw, timestamp`

func (r *EventRepository) Insert(ctx context.Context, e *models.TelemetryEvent) error {
	payloadJSON, _ := json.Marshal(e.Payload)
	if e.ID == uuid.Nil {
		e.ID = uuid.New()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}

	// session_id is nullable: an event whose session could not be resolved is still kept.
	var sessionID any
	if e.SessionID != uuid.Nil {
		sessionID = e.SessionID
	}

	query := `
		INSERT INTO telemetry_events (
			id, session_id, honeypot_id, source, event_type, severity,
			attacker_ip, protocol, payload, command, username, password,
			file_path, http_method, http_path, user_agent,
			mitre_tactic, mitre_technique, auth_success, raw, timestamp
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
		)
	`
	_, err := r.pool.Exec(ctx, query,
		e.ID, sessionID, e.HoneypotID, e.Source, e.EventType, e.Severity,
		e.AttackerIP, e.Protocol, payloadJSON, e.Command, e.Username, e.Password,
		e.FilePath, e.HTTPMethod, e.HTTPPath, e.UserAgent,
		e.MITRETactic, e.MITRETech, e.AuthSuccess, e.Raw, e.Timestamp,
	)
	return err
}

// ListBySession returns the most recent events of a session, newest first.
func (r *EventRepository) ListBySession(ctx context.Context, sessionID uuid.UUID, limit int) ([]*models.TelemetryEvent, error) {
	query := `SELECT ` + eventColumns + `
		FROM telemetry_events
		WHERE session_id = $1
		ORDER BY timestamp DESC
		LIMIT $2`
	rows, err := r.pool.Query(ctx, query, sessionID, limit)
	if err != nil {
		return nil, fmt.Errorf("listing events by session: %w", err)
	}
	return scanEvents(rows)
}

// ListBySessionChronological returns up to limit of the latest events of a session, oldest first.
func (r *EventRepository) ListBySessionChronological(ctx context.Context, sessionID uuid.UUID, limit int) ([]*models.TelemetryEvent, error) {
	events, err := r.ListBySession(ctx, sessionID, limit)
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	return events, nil
}

func (r *EventRepository) ListRecent(ctx context.Context, limit int) ([]*models.TelemetryEvent, error) {
	query := `SELECT ` + eventColumns + `
		FROM telemetry_events
		ORDER BY timestamp DESC
		LIMIT $1`
	rows, err := r.pool.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("listing recent events: %w", err)
	}
	return scanEvents(rows)
}

func (r *EventRepository) CountByHoneypot(ctx context.Context, honeypotID uuid.UUID) (int64, error) {
	var count int64
	err := r.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM telemetry_events WHERE honeypot_id = $1`, honeypotID,
	).Scan(&count)
	return count, err
}

func scanEvents(rows pgx.Rows) ([]*models.TelemetryEvent, error) {
	defer rows.Close()
	events := []*models.TelemetryEvent{}
	for rows.Next() {
		e := &models.TelemetryEvent{}
		var payloadJSON []byte
		err := rows.Scan(
			&e.ID, &e.SessionID, &e.HoneypotID, &e.Source, &e.EventType, &e.Severity,
			&e.AttackerIP, &e.Protocol, &payloadJSON, &e.Command, &e.Username, &e.Password,
			&e.FilePath, &e.HTTPMethod, &e.HTTPPath, &e.UserAgent,
			&e.MITRETactic, &e.MITRETech, &e.AuthSuccess, &e.Raw, &e.Timestamp,
		)
		if err != nil {
			return nil, fmt.Errorf("scanning event: %w", err)
		}
		if payloadJSON != nil {
			_ = json.Unmarshal(payloadJSON, &e.Payload)
		}
		events = append(events, e)
	}
	return events, rows.Err()
}
