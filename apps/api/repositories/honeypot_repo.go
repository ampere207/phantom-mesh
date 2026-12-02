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

// HoneypotRepository handles all database operations for honeypot records.
type HoneypotRepository struct {
	pool *pgxpool.Pool
}

func NewHoneypotRepository(pool *pgxpool.Pool) *HoneypotRepository {
	return &HoneypotRepository{pool: pool}
}

func (r *HoneypotRepository) Create(ctx context.Context, h *models.Honeypot) error {
	configJSON, _ := json.Marshal(h.Config)
	tagsJSON, _ := json.Marshal(h.Tags)

	query := `
		INSERT INTO honeypots (
			id, name, type, protocol, status, container_id, container_name,
			image_name, bind_address, external_port, internal_port,
			config, tags, description, created_at, updated_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16
		)
	`
	now := time.Now().UTC()
	h.CreatedAt = now
	h.UpdatedAt = now

	_, err := r.pool.Exec(ctx, query,
		h.ID, h.Name, h.Type, h.Protocol, h.Status,
		h.ContainerID, h.ContainerName, h.ImageName, h.BindAddress,
		h.ExternalPort, h.InternalPort, configJSON, tagsJSON,
		h.Description, h.CreatedAt, h.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("inserting honeypot: %w", err)
	}
	return nil
}

func (r *HoneypotRepository) GetByID(ctx context.Context, id uuid.UUID) (*models.Honeypot, error) {
	query := `
		SELECT id, name, type, protocol, status, container_id, container_name,
			image_name, bind_address, external_port, internal_port,
			config, tags, description, interaction_count, session_count,
			last_interaction, deployed_at, created_at, updated_at
		FROM honeypots WHERE id = $1
	`
	row := r.pool.QueryRow(ctx, query, id)
	return scanHoneypot(row)
}

func (r *HoneypotRepository) List(ctx context.Context) ([]*models.Honeypot, error) {
	query := `
		SELECT id, name, type, protocol, status, container_id, container_name,
			image_name, bind_address, external_port, internal_port,
			config, tags, description, interaction_count, session_count,
			last_interaction, deployed_at, created_at, updated_at
		FROM honeypots ORDER BY created_at DESC
	`
	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("listing honeypots: %w", err)
	}
	defer rows.Close()

	var honeypots []*models.Honeypot
	for rows.Next() {
		h, err := scanHoneypot(rows)
		if err != nil {
			return nil, err
		}
		honeypots = append(honeypots, h)
	}
	return honeypots, rows.Err()
}

func (r *HoneypotRepository) UpdateStatus(ctx context.Context, id uuid.UUID, status models.HoneypotStatus, containerID string) error {
	query := `
		UPDATE honeypots
		SET status = $1, container_id = $2, updated_at = $3
		WHERE id = $4
	`
	_, err := r.pool.Exec(ctx, query, status, containerID, time.Now().UTC(), id)
	return err
}

func (r *HoneypotRepository) SetDeployedAt(ctx context.Context, id uuid.UUID) error {
	now := time.Now().UTC()
	_, err := r.pool.Exec(ctx,
		`UPDATE honeypots SET deployed_at = $1, updated_at = $1 WHERE id = $2`,
		now, id,
	)
	return err
}

func (r *HoneypotRepository) IncrementInteraction(ctx context.Context, id uuid.UUID) error {
	now := time.Now().UTC()
	_, err := r.pool.Exec(ctx,
		`UPDATE honeypots SET interaction_count = interaction_count + 1, last_interaction = $1, updated_at = $1 WHERE id = $2`,
		now, id,
	)
	return err
}

func (r *HoneypotRepository) Update(ctx context.Context, h *models.Honeypot) error {
	tagsJSON, _ := json.Marshal(h.Tags)
	configJSON, _ := json.Marshal(h.Config)

	query := `
		UPDATE honeypots
		SET name = $1, description = $2, tags = $3, config = $4, updated_at = $5
		WHERE id = $6
	`
	_, err := r.pool.Exec(ctx, query,
		h.Name, h.Description, tagsJSON, configJSON, time.Now().UTC(), h.ID,
	)
	return err
}

func (r *HoneypotRepository) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM honeypots WHERE id = $1`, id)
	return err
}

// scanHoneypot scans a single row into a Honeypot model.
func scanHoneypot(row pgx.Row) (*models.Honeypot, error) {
	h := &models.Honeypot{}
	var configJSON, tagsJSON []byte

	err := row.Scan(
		&h.ID, &h.Name, &h.Type, &h.Protocol, &h.Status,
		&h.ContainerID, &h.ContainerName, &h.ImageName, &h.BindAddress,
		&h.ExternalPort, &h.InternalPort, &configJSON, &tagsJSON,
		&h.Description, &h.InteractionCount, &h.SessionCount,
		&h.LastInteraction, &h.DeployedAt, &h.CreatedAt, &h.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scanning honeypot row: %w", err)
	}

	if configJSON != nil {
		_ = json.Unmarshal(configJSON, &h.Config)
	}
	if tagsJSON != nil {
		_ = json.Unmarshal(tagsJSON, &h.Tags)
	}
	if h.Tags == nil {
		h.Tags = []string{}
	}
	if h.Config == nil {
		h.Config = map[string]interface{}{}
	}
	return h, nil
}

const honeypotColumns = `
	id, name, type, protocol, status, container_id, container_name,
	image_name, bind_address, external_port, internal_port,
	config, tags, description, interaction_count, session_count,
	last_interaction, deployed_at, created_at, updated_at`

// Exists reports whether a honeypot with this ID is registered.
func (r *HoneypotRepository) Exists(ctx context.Context, id uuid.UUID) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM honeypots WHERE id = $1)`, id).Scan(&exists)
	return exists, err
}

// IncrementSessions bumps the honeypot's session counter when a new attacker session starts.
func (r *HoneypotRepository) IncrementSessions(ctx context.Context, id uuid.UUID) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE honeypots SET session_count = session_count + 1, updated_at = $1 WHERE id = $2`,
		time.Now().UTC(), id,
	)
	return err
}

// UsedPorts returns the host ports held by honeypots that are not stopped.
func (r *HoneypotRepository) UsedPorts(ctx context.Context) (map[int]bool, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT external_port FROM honeypots WHERE status NOT IN ('stopped', 'error')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	used := map[int]bool{}
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		used[p] = true
	}
	return used, rows.Err()
}

// ListRunningWithTag returns honeypots that are not stopped and carry the given tag.
func (r *HoneypotRepository) ListRunningWithTag(ctx context.Context, tag string) ([]*models.Honeypot, error) {
	tagJSON, _ := json.Marshal([]string{tag})
	rows, err := r.pool.Query(ctx, `SELECT `+honeypotColumns+`
		FROM honeypots
		WHERE status NOT IN ('stopped', 'error') AND tags @> $1::jsonb
		ORDER BY created_at ASC`, tagJSON)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.Honeypot{}
	for rows.Next() {
		h, err := scanHoneypot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// UpsertStatic registers a compose-managed honeypot under a fixed ID. Existing
// rows keep their counters and history; only identity fields are refreshed.
func (r *HoneypotRepository) UpsertStatic(ctx context.Context, h *models.Honeypot) error {
	configJSON, _ := json.Marshal(h.Config)
	tagsJSON, _ := json.Marshal(h.Tags)
	now := time.Now().UTC()
	_, err := r.pool.Exec(ctx, `
		INSERT INTO honeypots (
			id, name, type, protocol, status, container_id, container_name,
			image_name, bind_address, external_port, internal_port,
			config, tags, description, deployed_at, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$15,$15)
		ON CONFLICT (id) DO UPDATE SET
			type = EXCLUDED.type,
			protocol = EXCLUDED.protocol,
			container_id = EXCLUDED.container_id,
			container_name = EXCLUDED.container_name,
			external_port = EXCLUDED.external_port,
			internal_port = EXCLUDED.internal_port,
			config = honeypots.config || EXCLUDED.config,
			tags = EXCLUDED.tags,
			status = CASE WHEN honeypots.status IN ('stopped','error') THEN EXCLUDED.status ELSE honeypots.status END,
			updated_at = EXCLUDED.updated_at`,
		h.ID, h.Name, h.Type, h.Protocol, h.Status, h.ContainerID, h.ContainerName,
		h.ImageName, h.BindAddress, h.ExternalPort, h.InternalPort,
		configJSON, tagsJSON, h.Description, now,
	)
	return err
}

// UpdatePort changes the host port recorded for a honeypot.
func (r *HoneypotRepository) UpdatePort(ctx context.Context, id uuid.UUID, port int) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE honeypots SET external_port = $1, updated_at = $2 WHERE id = $3`,
		port, time.Now().UTC(), id)
	return err
}
