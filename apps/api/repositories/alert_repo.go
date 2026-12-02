package repositories

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/phantommesh/api/models"
)

// AlertRepository stores threat alerts raised by the alert engine.
type AlertRepository struct {
	pool *pgxpool.Pool
}

func NewAlertRepository(pool *pgxpool.Pool) *AlertRepository {
	return &AlertRepository{pool: pool}
}

func (r *AlertRepository) Insert(ctx context.Context, a *models.Alert) error {
	if a.ID == uuid.Nil {
		a.ID = uuid.New()
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	if a.EventIDs == nil {
		a.EventIDs = []uuid.UUID{}
	}
	var sessionID any
	if a.SessionID != uuid.Nil {
		sessionID = a.SessionID
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO alerts (id, session_id, honeypot_id, title, description, severity,
			event_ids, mitre_tactic, mitre_technique, is_resolved, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,false,$10)`,
		a.ID, sessionID, a.HoneypotID, a.Title, a.Description, a.Severity,
		a.EventIDs, a.MITRETactic, a.MITRETech, a.CreatedAt,
	)
	return err
}

// RecentlyRaised reports whether the same alert already fired for this session
// (or, without a session, for this honeypot) inside the window.
func (r *AlertRepository) RecentlyRaised(ctx context.Context, sessionID, honeypotID uuid.UUID, title string, window time.Duration) (bool, error) {
	since := time.Now().UTC().Add(-window)
	var exists bool
	var err error
	if sessionID != uuid.Nil {
		err = r.pool.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM alerts WHERE session_id = $1 AND title = $2 AND created_at > $3)`,
			sessionID, title, since).Scan(&exists)
	} else {
		err = r.pool.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM alerts WHERE honeypot_id = $1 AND title = $2 AND created_at > $3)`,
			honeypotID, title, since).Scan(&exists)
	}
	return exists, err
}

// List returns alerts newest first. resolved filters by state when non-nil.
func (r *AlertRepository) List(ctx context.Context, resolved *bool, limit int) ([]*models.Alert, error) {
	query := `
		SELECT id, COALESCE(session_id, '00000000-0000-0000-0000-000000000000'::uuid), honeypot_id,
			title, description, severity, event_ids, mitre_tactic, mitre_technique,
			is_resolved, created_at, resolved_at
		FROM alerts`
	args := []any{}
	if resolved != nil {
		query += ` WHERE is_resolved = $1`
		args = append(args, *resolved)
	}
	query += fmt.Sprintf(` ORDER BY created_at DESC LIMIT %d`, limit)

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("listing alerts: %w", err)
	}
	defer rows.Close()

	alerts := []*models.Alert{}
	for rows.Next() {
		a := &models.Alert{}
		if err := rows.Scan(&a.ID, &a.SessionID, &a.HoneypotID, &a.Title, &a.Description,
			&a.Severity, &a.EventIDs, &a.MITRETactic, &a.MITRETech,
			&a.IsResolved, &a.CreatedAt, &a.ResolvedAt); err != nil {
			return nil, fmt.Errorf("scanning alert: %w", err)
		}
		alerts = append(alerts, a)
	}
	return alerts, rows.Err()
}

// Resolve marks an alert as handled. It returns ErrNotFound for unknown IDs.
func (r *AlertRepository) Resolve(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE alerts SET is_resolved = true, resolved_at = $1 WHERE id = $2`,
		time.Now().UTC(), id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *AlertRepository) CountOpen(ctx context.Context) (int, error) {
	var n int
	err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM alerts WHERE NOT is_resolved`).Scan(&n)
	return n, err
}
