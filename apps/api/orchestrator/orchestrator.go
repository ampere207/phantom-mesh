package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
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

// Errors callers can map onto HTTP status codes.
var (
	ErrInvalidRequest = errors.New("invalid deployment request")
	ErrPortInUse      = errors.New("host port already in use")
	ErrNoFreePort     = errors.New("no free port left in the decoy port range")
	ErrStaticHoneypot = errors.New("honeypot is managed by docker compose")
)

// TagStatic marks honeypots started by docker compose; TagAdaptive marks runtime decoys.
const (
	TagStatic   = "static"
	TagAdaptive = "adaptive"
)

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.\-()]{1,63}$`)

// Orchestrator is the central engine responsible for managing the full lifecycle
// of deceptive services — from provisioning Docker containers to registering
// honeypots and routing telemetry into the pipeline.
type Orchestrator struct {
	cfg          *config.Config
	log          *zap.Logger
	docker       *utils.DockerClient
	registry     *Registry
	honeypotRepo *repositories.HoneypotRepository
	neo4j        *repositories.Neo4jClient

	mu sync.RWMutex
	// activeContainers tracks containerID → honeypotID for fast lookups.
	activeContainers map[string]uuid.UUID
	// reservedPorts holds ports picked by in-flight deployments.
	reservedPorts map[int]bool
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
		reservedPorts:    make(map[int]bool),
	}
}

// Registry exposes the adapter registry.
func (o *Orchestrator) Registry() *Registry { return o.registry }

// IsStatic reports whether a honeypot is owned by docker compose rather than the API.
func IsStatic(hp *models.Honeypot) bool {
	for _, t := range hp.Tags {
		if t == TagStatic {
			return true
		}
	}
	return false
}

// containerRef is how Docker is asked about a honeypot's container. Compose-managed
// sensors are addressed by name, because compose may recreate them with a new ID.
func containerRef(hp *models.Honeypot) string {
	if IsStatic(hp) && hp.ContainerName != "" {
		return hp.ContainerName
	}
	if hp.ContainerID != "" {
		return hp.ContainerID
	}
	return hp.ContainerName
}

// Deploy provisions and starts a new deceptive service based on a DeploymentRequest.
// ExternalPort 0 lets the orchestrator pick a free port from the decoy range.
func (o *Orchestrator) Deploy(ctx context.Context, req *models.DeploymentRequest) (*models.Honeypot, error) {
	adapter, err := o.registry.Get(req.Type)
	if err != nil {
		return nil, fmt.Errorf("%w: unknown honeypot type %q", ErrInvalidRequest, req.Type)
	}
	req.Name = strings.TrimSpace(req.Name)
	if !namePattern.MatchString(req.Name) {
		return nil, fmt.Errorf("%w: name must be 2-64 characters of letters, digits, spaces, . _ - ( )", ErrInvalidRequest)
	}
	if req.Protocol == "" {
		req.Protocol = adapter.Protocol()
	}
	if req.ExternalPort != 0 && (req.ExternalPort < 1 || req.ExternalPort > 65535) {
		return nil, fmt.Errorf("%w: external_port must be between 1 and 65535", ErrInvalidRequest)
	}
	if req.Config == nil {
		req.Config = map[string]interface{}{}
	}
	if req.Tags == nil {
		req.Tags = []string{}
	}
	// Callers cannot impersonate compose-managed sensors.
	req.Tags = removeTag(req.Tags, TagStatic)

	autoPort := req.ExternalPort == 0
	port := req.ExternalPort
	if autoPort {
		if port, err = o.allocatePort(ctx); err != nil {
			return nil, err
		}
	} else if err := o.reservePort(ctx, port); err != nil {
		return nil, err
	}

	hp := &models.Honeypot{
		ID:           uuid.New(),
		Name:         req.Name,
		Type:         req.Type,
		Protocol:     req.Protocol,
		Status:       models.HoneypotStatusPending,
		ImageName:    adapter.ImageName(),
		BindAddress:  "0.0.0.0",
		ExternalPort: port,
		InternalPort: adapter.DefaultPort(),
		Config:       req.Config,
		Tags:         req.Tags,
		Description:  req.Description,
	}
	hp.ContainerName = fmt.Sprintf("phantommesh-%s-%s", strings.ReplaceAll(string(req.Type), "_", "-"), hp.ID.String()[:8])

	// Persist to database first so we have a record even if Docker fails.
	if err := o.honeypotRepo.Create(ctx, hp); err != nil {
		o.releasePort(port)
		return nil, fmt.Errorf("persisting honeypot record: %w", err)
	}

	o.log.Info("deploying deceptive service",
		zap.String("honeypot_id", hp.ID.String()),
		zap.String("type", string(hp.Type)),
		zap.Int("port", hp.ExternalPort),
	)
	_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusDeploying, "")

	containerID, err := o.launch(ctx, hp, adapter)
	// When we picked the port ourselves, a race with another process is retried on a new port.
	for attempt := 0; autoPort && utils.IsPortConflict(err) && attempt < 5; attempt++ {
		o.releasePort(hp.ExternalPort)
		next, allocErr := o.allocatePort(ctx)
		if allocErr != nil {
			err = allocErr
			break
		}
		hp.ExternalPort = next
		o.log.Warn("port conflict, retrying deployment on another port", zap.Int("port", next))
		_ = o.honeypotRepo.UpdatePort(ctx, hp.ID, next)
		containerID, err = o.launch(ctx, hp, adapter)
	}
	o.releasePort(hp.ExternalPort)
	if err != nil {
		// Nothing is running and no telemetry can reference it yet: drop the record
		// instead of leaving an orphaned "error" honeypot behind.
		if delErr := o.honeypotRepo.Delete(context.Background(), hp.ID); delErr != nil {
			_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusError, "")
		}
		if utils.IsPortConflict(err) {
			return nil, fmt.Errorf("%w: %d", ErrPortInUse, hp.ExternalPort)
		}
		return nil, fmt.Errorf("launching container: %w", err)
	}

	hp.ContainerID = containerID
	hp.Status = models.HoneypotStatusActive
	if err := o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusActive, containerID); err != nil {
		o.log.Warn("failed to update honeypot status after container launch", zap.Error(err))
	}
	if err := o.honeypotRepo.SetDeployedAt(ctx, hp.ID); err != nil {
		o.log.Warn("failed to set deployed_at", zap.Error(err))
	}

	o.registerInGraph(hp)

	o.log.Info("deceptive service deployed successfully",
		zap.String("honeypot_id", hp.ID.String()),
		zap.String("container_id", utils.ShortID(containerID)),
		zap.Int("external_port", hp.ExternalPort),
	)

	now := time.Now().UTC()
	hp.DeployedAt = &now
	return hp, nil
}

// launch starts the container for an existing honeypot record.
func (o *Orchestrator) launch(ctx context.Context, hp *models.Honeypot, adapter honeypots.Adapter) (string, error) {
	spec := &honeypots.DeploymentSpec{
		HoneypotID:    hp.ID,
		ContainerName: hp.ContainerName,
		ImageName:     adapter.ImageName(),
		ExternalPort:  hp.ExternalPort,
		InternalPort:  hp.InternalPort,
		Env:           append(adapter.ContainerEnv(hp), o.commonEnv(hp)...),
		Labels:        adapter.ContainerLabels(hp),
		Network:       o.cfg.Docker.Network,
		RestartPolicy: "unless-stopped",
		Resources:     adapter.Resources(),
	}
	containerID, err := o.docker.RunContainer(ctx, spec)
	if err != nil {
		return "", err
	}
	o.mu.Lock()
	o.activeContainers[containerID] = hp.ID
	o.mu.Unlock()
	return containerID, nil
}

// commonEnv is what every honeypot needs to report telemetry back to the API.
func (o *Orchestrator) commonEnv(hp *models.Honeypot) []string {
	return []string{
		"PHANTOMMESH_API_URL=" + o.cfg.Telemetry.CallbackURL,
		"PHANTOMMESH_HONEYPOT_ID=" + hp.ID.String(),
		"HONEYPOT_ID=" + hp.ID.String(),
		"PHANTOMMESH_INGEST_TOKEN=" + o.cfg.Auth.IngestToken,
	}
}

func (o *Orchestrator) registerInGraph(hp *models.Honeypot) {
	go func() {
		gCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := o.neo4j.MergeHoneypotNode(gCtx, hp.ID.String(), hp.Name, string(hp.Type)); err != nil {
			o.log.Warn("failed to register honeypot in graph", zap.Error(err))
		}
	}()
}

// Stop halts a deceptive service. API-deployed containers are removed;
// compose-managed ones are only stopped so `docker compose up` can bring them back.
func (o *Orchestrator) Stop(ctx context.Context, honeypotID uuid.UUID) error {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return fmt.Errorf("fetching honeypot: %w", err)
	}

	if adapter, err := o.registry.Get(hp.Type); err == nil {
		_ = adapter.Teardown(ctx, hp)
	}

	if ref := containerRef(hp); ref != "" {
		if err := o.docker.StopContainer(ctx, ref, !IsStatic(hp)); err != nil {
			o.log.Warn("error stopping container", zap.String("container", utils.ShortID(ref)), zap.Error(err))
		}
	}

	containerID := hp.ContainerID
	if !IsStatic(hp) {
		containerID = ""
	}
	if err := o.honeypotRepo.UpdateStatus(ctx, honeypotID, models.HoneypotStatusStopped, containerID); err != nil {
		return err
	}

	o.mu.Lock()
	delete(o.activeContainers, hp.ContainerID)
	o.mu.Unlock()

	o.log.Info("deceptive service stopped", zap.String("honeypot_id", honeypotID.String()))
	return nil
}

// Restart brings a honeypot back up with its existing configuration.
// The honeypot keeps its ID, so its sessions, events and alerts stay attached.
func (o *Orchestrator) Restart(ctx context.Context, honeypotID uuid.UUID) (*models.Honeypot, error) {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return nil, fmt.Errorf("fetching honeypot: %w", err)
	}

	if IsStatic(hp) {
		ref := containerRef(hp)
		if err := o.docker.RestartContainer(ctx, ref); err != nil {
			return nil, fmt.Errorf("restarting container: %w", err)
		}
		id, _ := o.docker.ContainerID(ctx, ref)
		if id == "" {
			id = hp.ContainerID
		}
		_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusActive, id)
		hp.Status, hp.ContainerID = models.HoneypotStatusActive, id
		return hp, nil
	}

	adapter, err := o.registry.Get(hp.Type)
	if err != nil {
		return nil, err
	}

	// Remove the old container (by ID and by name, in case the ID was lost).
	for _, ref := range []string{hp.ContainerID, hp.ContainerName} {
		if ref != "" {
			_ = o.docker.StopContainer(ctx, ref, true)
		}
	}
	o.mu.Lock()
	delete(o.activeContainers, hp.ContainerID)
	o.mu.Unlock()

	_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusDeploying, "")
	containerID, err := o.launch(ctx, hp, adapter)
	if err != nil {
		_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusError, "")
		if utils.IsPortConflict(err) {
			return nil, fmt.Errorf("%w: %d", ErrPortInUse, hp.ExternalPort)
		}
		return nil, fmt.Errorf("relaunching container: %w", err)
	}
	_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusActive, containerID)
	_ = o.honeypotRepo.SetDeployedAt(ctx, hp.ID)

	hp.ContainerID = containerID
	hp.Status = models.HoneypotStatusActive
	now := time.Now().UTC()
	hp.DeployedAt = &now
	return hp, nil
}

// Delete stops a honeypot and removes its record (and, by cascade, its history).
// Compose-managed sensors cannot be deleted through the API.
func (o *Orchestrator) Delete(ctx context.Context, honeypotID uuid.UUID) error {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return err
	}
	if IsStatic(hp) {
		return ErrStaticHoneypot
	}
	if err := o.Stop(ctx, honeypotID); err != nil {
		o.log.Warn("stop before delete failed", zap.Error(err))
	}
	return o.honeypotRepo.Delete(ctx, honeypotID)
}

// GetContainerStatus returns the live status of a honeypot's container.
func (o *Orchestrator) GetContainerStatus(ctx context.Context, honeypotID uuid.UUID) (*honeypots.ContainerState, error) {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return nil, err
	}
	return o.ContainerStatus(ctx, hp)
}

// ContainerStatus inspects the container behind a honeypot record.
func (o *Orchestrator) ContainerStatus(ctx context.Context, hp *models.Honeypot) (*honeypots.ContainerState, error) {
	ref := containerRef(hp)
	if ref == "" {
		return &honeypots.ContainerState{Status: models.HoneypotStatusStopped}, nil
	}
	return o.docker.InspectContainer(ctx, ref)
}

// HealthCheck asks the honeypot's adapter whether the service accepts connections.
func (o *Orchestrator) HealthCheck(ctx context.Context, hp *models.Honeypot) error {
	adapter, err := o.registry.Get(hp.Type)
	if err != nil {
		return err
	}
	return adapter.HealthCheck(ctx, hp)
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

// Mutate updates a honeypot's metadata (tags, description) in response to an attacker.
func (o *Orchestrator) Mutate(ctx context.Context, honeypotID uuid.UUID, updates map[string]interface{}) error {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return fmt.Errorf("fetching honeypot: %w", err)
	}

	o.log.Info("mutating deceptive service metadata",
		zap.String("honeypot_id", hp.ID.String()),
		zap.Any("updates", updates))

	if tags, ok := updates["tags"].([]string); ok {
		for _, t := range tags {
			if !hasTag(hp.Tags, t) {
				hp.Tags = append(hp.Tags, t)
			}
		}
	}
	if desc, ok := updates["description"].(string); ok {
		hp.Description = desc
	}
	if cfg, ok := updates["config"].(map[string]interface{}); ok {
		if hp.Config == nil {
			hp.Config = map[string]interface{}{}
		}
		for k, v := range cfg {
			hp.Config[k] = v
		}
	}
	return o.honeypotRepo.Update(ctx, hp)
}

// RotateBanner gives a running honeypot a new identity (hostname, version banners,
// product name). The container is recreated with the new environment while its
// port, network, limits and honeypot ID stay the same. Works for compose-managed
// sensors too. Returns the applied config changes.
func (o *Orchestrator) RotateBanner(ctx context.Context, honeypotID uuid.UUID, seed int) (map[string]interface{}, error) {
	hp, err := o.honeypotRepo.GetByID(ctx, honeypotID)
	if err != nil {
		return nil, fmt.Errorf("fetching honeypot: %w", err)
	}
	if hp.Status != models.HoneypotStatusActive && hp.Status != models.HoneypotStatusDegraded {
		return nil, fmt.Errorf("honeypot is %s, not running", hp.Status)
	}
	adapter, err := o.registry.Get(hp.Type)
	if err != nil {
		return nil, err
	}

	changes := adapter.RotateBanner(hp, seed)
	if len(changes) == 0 {
		return nil, nil
	}
	if hp.Config == nil {
		hp.Config = map[string]interface{}{}
	}
	for k, v := range changes {
		hp.Config[k] = v
	}

	overrides := envMap(adapter.ContainerEnv(hp))
	_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusMutating, hp.ContainerID)

	newID, err := o.docker.RecreateWithEnv(ctx, containerRef(hp), overrides)
	if err != nil {
		_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusActive, hp.ContainerID)
		return nil, fmt.Errorf("recreating container: %w", err)
	}

	if err := o.honeypotRepo.Update(ctx, hp); err != nil {
		o.log.Warn("failed to persist rotated banner config", zap.Error(err))
	}
	_ = o.honeypotRepo.UpdateStatus(ctx, hp.ID, models.HoneypotStatusActive, newID)

	o.mu.Lock()
	delete(o.activeContainers, hp.ContainerID)
	o.activeContainers[newID] = hp.ID
	o.mu.Unlock()

	o.log.Info("banner rotated",
		zap.String("honeypot_id", hp.ID.String()),
		zap.Any("changes", changes),
		zap.String("container_id", utils.ShortID(newID)),
	)
	return changes, nil
}

// DeployHoneypot deploys a decoy by type on an automatically chosen port.
func (o *Orchestrator) DeployHoneypot(ctx context.Context, hpType models.HoneypotType, name string, tags []string, cfg map[string]interface{}) (*models.Honeypot, error) {
	adapter, err := o.registry.Get(hpType)
	if err != nil {
		return nil, err
	}
	req := &models.DeploymentRequest{
		Name:         name,
		Type:         hpType,
		Protocol:     adapter.Protocol(),
		ExternalPort: 0, // auto-allocate
		Description:  fmt.Sprintf("Adaptive decoy: %s", name),
		Config:       cfg,
		Tags:         tags,
	}
	return o.Deploy(ctx, req)
}

// RegisterStatic records the compose-managed sensors under their configured IDs
// so their telemetry passes the ingest check and they appear in the UI.
func (o *Orchestrator) RegisterStatic(ctx context.Context, statics []config.StaticHoneypot) {
	for _, s := range statics {
		id, err := uuid.Parse(s.ID)
		if err != nil {
			o.log.Warn("ignoring static honeypot with invalid ID", zap.String("name", s.Name), zap.String("id", s.ID))
			continue
		}
		adapter, err := o.registry.Get(models.HoneypotType(s.Type))
		if err != nil {
			o.log.Warn("ignoring static honeypot of unknown type", zap.String("type", s.Type))
			continue
		}

		hp := &models.Honeypot{
			ID:            id,
			Name:          s.Name,
			Type:          models.HoneypotType(s.Type),
			Protocol:      models.Protocol(s.Protocol),
			Status:        models.HoneypotStatusActive,
			ContainerName: s.ContainerName,
			ImageName:     adapter.ImageName(),
			BindAddress:   "0.0.0.0",
			ExternalPort:  s.ExternalPort,
			InternalPort:  s.InternalPort,
			Config:        map[string]interface{}{"managed_by": "compose"},
			Tags:          []string{TagStatic, "core"},
			Description:   s.Description,
		}
		state, _ := o.docker.InspectContainer(ctx, s.ContainerName)
		if state != nil && state.ContainerID != "" {
			hp.ContainerID = state.ContainerID
			if state.Status != models.HoneypotStatusActive {
				hp.Status = state.Status
			}
		} else {
			hp.Status = models.HoneypotStatusStopped
		}

		if err := o.honeypotRepo.UpsertStatic(ctx, hp); err != nil {
			o.log.Error("failed to register static honeypot", zap.String("name", s.Name), zap.Error(err))
			continue
		}
		o.registerInGraph(hp)
		o.log.Info("static honeypot registered",
			zap.String("name", s.Name), zap.String("id", s.ID), zap.String("status", string(hp.Status)))
	}
}

// allocatePort picks a free host port from the configured decoy range. A port is
// free when no honeypot record holds it, no running container publishes it, and
// no in-flight deployment has reserved it.
func (o *Orchestrator) allocatePort(ctx context.Context) (int, error) {
	used, err := o.usedPorts(ctx)
	if err != nil {
		return 0, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for p := o.cfg.Docker.PortRangeStart; p <= o.cfg.Docker.PortRangeEnd; p++ {
		if !used[p] && !o.reservedPorts[p] {
			o.reservedPorts[p] = true
			return p, nil
		}
	}
	return 0, ErrNoFreePort
}

// reservePort claims an explicitly requested port or reports it as taken.
func (o *Orchestrator) reservePort(ctx context.Context, port int) error {
	used, err := o.usedPorts(ctx)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if used[port] || o.reservedPorts[port] {
		return fmt.Errorf("%w: %d", ErrPortInUse, port)
	}
	o.reservedPorts[port] = true
	return nil
}

func (o *Orchestrator) releasePort(port int) {
	o.mu.Lock()
	delete(o.reservedPorts, port)
	o.mu.Unlock()
}

func (o *Orchestrator) usedPorts(ctx context.Context) (map[int]bool, error) {
	used, err := o.honeypotRepo.UsedPorts(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing used ports: %w", err)
	}
	if published, err := o.docker.PublishedPorts(ctx); err == nil {
		for p := range published {
			used[p] = true
		}
	} else {
		o.log.Warn("could not list published docker ports", zap.Error(err))
	}
	used[o.cfg.Server.Port] = true
	return used, nil
}

func envMap(env []string) map[string]string {
	out := make(map[string]string, len(env))
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i > 0 {
			out[kv[:i]] = kv[i+1:]
		}
	}
	return out
}

func hasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

func removeTag(tags []string, tag string) []string {
	out := tags[:0:0]
	for _, t := range tags {
		if t != tag {
			out = append(out, t)
		}
	}
	return out
}
