package orchestrator

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/google/uuid"
	"github.com/phantommesh/api/core/config"
	"github.com/phantommesh/api/honeypots"
	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/repositories"
	"github.com/phantommesh/api/utils"
)

// Orchestrator is the central engine responsible for managing the full lifecycle
// of deceptive services — from provisioning Docker containers to registering
// honeypots and routing telemetry into the pipeline.
type Orchestrator struct {
	cfg        *config.Config
	log        *zap.Logger
	docker     *utils.DockerClient
	registry   *Registry
	honeypotRepo *repositories.HoneypotRepository
	neo4j      *repositories.Neo4jClient
	mu         sync.RWMutex
	// activeContainers tracks containerID → honeypotID for fast lookups.
	activeContainers map[string]uuid.UUID
}

// New constructs an Orchestrator with all required dependencies.
func New(
	cfg *config.Config,
	log *zap.Logger,
	docker *utils.DockerClient,
	registry *Registry,
	honeypotRepo *repositories.HoneypotRepository,
	neo4j *repositories.Neo4jClient,
) *Orchestrator {
	return &Orchestrator{
		cfg:              cfg,
		log:              log,
		docker:           docker,
		registry:         registry,
		honeypotRepo:     honeypotRepo,
		neo4j:            neo4j,
		activeContainers: make(map[string]uuid.UUID),
	}
}

// Deploy provisions and starts a new deceptive service based on a DeploymentRequest.
// This is the primary entry point for spinning up honeypots.
func (o *Orchestrator) Deploy(ctx context.Context, req *models.DeploymentRequest) (*models.Honeypot, error) {
	adapter, err := o.registry.Get(req.Type)
	if err != nil {
		return nil, fmt.Errorf("unknown honeypot type %q: %w", req.Type, err)
	}

	// Build the honeypot domain object.
	hp := &models.Honeypot{
		ID:           uuid.New(),
		Name:         req.Name,
		Type:         req.Type,
		Protocol:     req.Protocol,
		Status:       models.HoneypotStatusPending,
		ImageName:    adapter.ImageName(),
		BindAddress:  "0.0.0.0",
		ExternalPort: req.ExternalPort,
		InternalPort: adapter.DefaultPort(),
		Config:       req.Config,
		Tags:         req.Tags,
		Description:  req.Description,
		ContainerName: fmt.Sprintf("phantommesh-%s-%s", req.Type, hp_shortID(uuid.New())),
	}
	// Fix: generate ContainerName before using hp.ID
	hp.ContainerName = fmt.Sprintf("phantommesh-%s-%s", req.Type, hp_shortID(hp.ID))

	// Persist to database first so we have a record even if Docker fails.
	if err := o.honeypotRepo.Create(ctx, hp); err != nil {
		return nil, fmt.Errorf("persisting honeypot record: %w", err)
	}

	o.log.Info("deploying deceptive service",
		zap.String("honeypot_id", hp.ID.String()),
		zap.String("type", string(hp.Type)),
		zap.Int("port", hp.ExternalPort),
	)

	// Update status to deploying.
	_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusDeploying, "")

	// Build the deployment spec for Docker.
	spec := &honeypots.DeploymentSpec{
		HoneypotID:    hp.ID,
		ContainerName: hp.ContainerName,
		ImageName:     adapter.ImageName(),
		ExternalPort:  hp.ExternalPort,
		InternalPort:  hp.InternalPort,
		Env:           adapter.ContainerEnv(hp),
		Labels:        adapter.ContainerLabels(hp),
		Network:       o.cfg.Docker.Network,
		RestartPolicy: "unless-stopped",
	}

	// Launch the container.
	containerID, err := o.docker.RunContainer(ctx, spec)
	if err != nil {
		_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusError, "")
		return nil, fmt.Errorf("launching container: %w", err)
	}

	hp.ContainerID = containerID
	hp.Status = models.HoneypotStatusActive

	// Persist the container ID and active status.
	if err := o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusActive, containerID); err != nil {
		o.log.Warn("failed to update honeypot status after container launch", zap.Error(err))
	}
	if err := o.honeypotRepo.SetDeployedAt(ctx, hp.ID); err != nil {
		o.log.Warn("failed to set deployed_at", zap.Error(err))
	}

	// Register in the behavioral graph.
	go func() {
		gCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := o.neo4j.MergeHoneypotNode(gCtx, hp.ID.String(), hp.Name, string(hp.Type)); err != nil {
			o.log.Warn("failed to register honeypot in graph", zap.Error(err))
		}
	}()

	// Track in memory.
	o.mu.Lock()
	o.activeContainers[containerID] = hp.ID
	o.mu.Unlock()

	o.log.Info("deceptive service deployed successfully",
		zap.String("honeypot_id", hp.ID.String()),
		zap.String("container_id", containerID[:12]),
		zap.Int("external_port", hp.ExternalPort),
	)

	now := time.Now().UTC()
	hp.DeployedAt = &now
	return hp, nil
}

// Stop terminates and removes a running deceptive service container.
func (o *Orchestrator) Stop(ctx context.Context, honeypotID uuid.UUID) error {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return fmt.Errorf("fetching honeypot: %w", err)
	}

	if hp.ContainerID != "" {
		if err := o.docker.StopContainer(ctx, hp.ContainerID); err != nil {
			o.log.Warn("error stopping container", zap.String("container", hp.ContainerID[:12]), zap.Error(err))
		}
	}

	_ = o.honeypotRepo.UpdateStatus(ctx, honeypotID, models.HoneypotStatusStopped, hp.ContainerID)

	o.mu.Lock()
	delete(o.activeContainers, hp.ContainerID)
	o.mu.Unlock()

	o.log.Info("deceptive service stopped", zap.String("honeypot_id", honeypotID.String()))
	return nil
}

// Restart stops and re-deploys a honeypot with its existing configuration.
func (o *Orchestrator) Restart(ctx context.Context, honeypotID uuid.UUID) (*models.Honeypot, error) {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return nil, fmt.Errorf("fetching honeypot: %w", err)
	}

	if err := o.Stop(ctx, honeypotID); err != nil {
		o.log.Warn("error during stop before restart", zap.Error(err))
	}

	req := &models.DeploymentRequest{
		Name:         hp.Name,
		Type:         hp.Type,
		Protocol:     hp.Protocol,
		ExternalPort: hp.ExternalPort,
		Description:  hp.Description,
		Config:       hp.Config,
		Tags:         hp.Tags,
	}

	// Delete old record and redeploy.
	_ = o.honeypotRepo.Delete(ctx, honeypotID)
	return o.Deploy(ctx, req)
}

// GetContainerStatus returns the live status of a honeypot's container.
func (o *Orchestrator) GetContainerStatus(ctx context.Context, honeypotID uuid.UUID) (*honeypots.ContainerState, error) {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return nil, err
	}
	if hp.ContainerID == "" {
		return &honeypots.ContainerState{Status: models.HoneypotStatusStopped}, nil
	}
	return o.docker.InspectContainer(ctx, hp.ContainerID)
}

// ActiveHoneypotIDs returns the IDs of all currently tracked active honeypots.
func (o *Orchestrator) ActiveHoneypotIDs() []uuid.UUID {
	o.mu.RLock()
	defer o.mu.RUnlock()
	ids := make([]uuid.UUID, 0, len(o.activeContainers))
	for _, id := range o.activeContainers {
		ids = append(ids, id)
	}
	return ids
}

// Mutate dynamically updates a honeypot's properties in response to an attacker.
// This triggers 'mutating' state and updates the underlying service behavior.
func (o *Orchestrator) Mutate(ctx context.Context, honeypotID uuid.UUID, updates map[string]interface{}) error {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return fmt.Errorf("fetching honeypot: %w", err)
	}

	o.log.Info("mutating deceptive service", 
		zap.String("honeypot_id", hp.ID.String()), 
		zap.Any("updates", updates))

	// 1. Mark as mutating in DB/UI
	if err := o.honeypotRepo.UpdateStatus(ctx, hp.ID, "mutating", hp.ContainerID); err != nil {
		return err
	}

	// Simulation of delay for realism/orchestration time
	time.Sleep(2 * time.Second)

	// 2. Apply metadata updates
	if tags, ok := updates["tags"].([]string); ok {
		hp.Tags = append(hp.Tags, tags...)
	}
	
	if desc, ok := updates["description"].(string); ok {
		hp.Description = desc
	}

	// 3. Persist changes
	if err := o.honeypotRepo.Update(ctx, hp); err != nil {
		return fmt.Errorf("failed to persist mutation: %w", err)
	}

	// 4. Return to active status
	return o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusActive, hp.ContainerID)
}

// DeployHoneypot is a simplified wrapper for deploying a honeypot by type and name.
func (o *Orchestrator) DeployHoneypot(ctx context.Context, hpType, name string) (*models.Honeypot, error) {
	hpT := models.HoneypotType(hpType)
	adapter, err := o.registry.Get(hpT)
	if err != nil {
		return nil, err
	}

	req := &models.DeploymentRequest{
		Name:         name,
		Type:         hpT,
		Protocol:     adapter.Protocol(),
		ExternalPort: o.findFreePort(), // Utility to find a port
		Description:  fmt.Sprintf("Adaptive decoy: %s", name),
		Tags:         []string{"adaptive", "dynamic"},
	}

	return o.Deploy(ctx, req)
}

func (o *Orchestrator) findFreePort() int {
	// Simple port allocation logic starting from 20000
	o.mu.Lock()
	defer o.mu.Unlock()
	
	// In a real implementation, we'd check if the port is in use.
	// For now, we'll just increment from a base.
	base := 20000 + len(o.activeContainers)
	return base
}

// hp_shortID returns the first 8 characters of a UUID for container naming.
func hp_shortID(id uuid.UUID) string {
	s := id.String()
	if len(s) >= 8 {
		return s[:8]
	}
	return s
}
