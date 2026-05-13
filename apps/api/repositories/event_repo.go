package repositories

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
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

func (r *EventRepository) Insert(ctx context.Context, e *models.TelemetryEvent) error {
	payloadJSON, _ := json.Marshal(e.Payload)
	if e.ID == uuid.Nil {
		e.ID = uuid.New()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}

	query := `
		INSERT INTO telemetry_events (
			id, session_id, honeypot_id, source, event_type, severity,
			attacker_ip, protocol, payload, command, username, password,
			file_path, http_method, http_path, user_agent,
			mitre_tactic, mitre_technique, raw, timestamp
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20
		)
	`
	_, err := r.pool.Exec(ctx, query,
		e.ID, e.SessionID, e.HoneypotID, e.Source, e.EventType, e.Severity,
		e.AttackerIP, e.Protocol, payloadJSON, e.Command, e.Username, e.Password,
		e.FilePath, e.HTTPMethod, e.HTTPPath, e.UserAgent,
		e.MITRETactic, e.MITRETech, e.Raw, e.Timestamp,
	)
	return err
}

func (r *EventRepository) ListBySession(ctx context.Context, sessionID uuid.UUID, limit int) ([]*models.TelemetryEvent, error) {
	query := `
		SELECT id, session_id, honeypot_id, source, event_type, severity,
			attacker_ip, protocol, payload, command, username, password,
			file_path, http_method, http_path, user_agent,
			mitre_tactic, mitre_technique, raw, timestamp
		FROM telemetry_events
		WHERE session_id = $1
		ORDER BY timestamp DESC
		LIMIT $2
	`
	rows, err := r.pool.Query(ctx, query, sessionID, limit)
	if err != nil {
		return nil, fmt.Errorf("listing events by session: %w", err)
	}
	defer rows.Close()

	var events []*models.TelemetryEvent
	for rows.Next() {
		e := &models.TelemetryEvent{}
		var payloadJSON []byte
		err := rows.Scan(
			&e.ID, &e.SessionID, &e.HoneypotID, &e.Source, &e.EventType, &e.Severity,
			&e.AttackerIP, &e.Protocol, &payloadJSON, &e.Command, &e.Username, &e.Password,
			&e.FilePath, &e.HTTPMethod, &e.HTTPPath, &e.UserAgent,
			&e.MITRETactic, &e.MITRETech, &e.Raw, &e.Timestamp,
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

func (r *EventRepository) ListRecent(ctx context.Context, limit int) ([]*models.TelemetryEvent, error) {
	query := `
		SELECT id, session_id, honeypot_id, source, event_type, severity,
			attacker_ip, protocol, payload, command, username, password,
			file_path, http_method, http_path, user_agent,
			mitre_tactic, mitre_technique, raw, timestamp
		FROM telemetry_events
		ORDER BY timestamp DESC
		LIMIT $1
	`
	rows, err := r.pool.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("listing recent events: %w", err)
	}
	defer rows.Close()

	var events []*models.TelemetryEvent
	for rows.Next() {
		e := &models.TelemetryEvent{}
		var payloadJSON []byte
		err := rows.Scan(
			&e.ID, &e.SessionID, &e.HoneypotID, &e.Source, &e.EventType, &e.Severity,
			&e.AttackerIP, &e.Protocol, &payloadJSON, &e.Command, &e.Username, &e.Password,
			&e.FilePath, &e.HTTPMethod, &e.HTTPPath, &e.UserAgent,
			&e.MITRETactic, &e.MITRETech, &e.Raw, &e.Timestamp,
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

func (r *EventRepository) CountByHoneypot(ctx context.Context, honeypotID uuid.UUID) (int64, error) {
	var count int64
	err := r.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM telemetry_events WHERE honeypot_id = $1`, honeypotID,
	).Scan(&count)
	return count, err
}
