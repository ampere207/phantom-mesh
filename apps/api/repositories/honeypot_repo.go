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
		return nil, fmt.Errorf("scanning honeypot row: %w", err)
	}

	if configJSON != nil {
		_ = json.Unmarshal(configJSON, &h.Config)
	}
	if tagsJSON != nil {
		_ = json.Unmarshal(tagsJSON, &h.Tags)
	}
	return h, nil
}
