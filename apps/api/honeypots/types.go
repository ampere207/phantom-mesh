package honeypots

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/phantommesh/api/models"
)

// Adapter is the interface all honeypot technology adapters must implement.
// Each adapter translates raw honeypot events into normalized TelemetryEvents
// and describes how to run its Docker container.
type Adapter interface {
	// Type returns the honeypot technology identifier.
	Type() models.HoneypotType

	// ImageName returns the Docker image used by this adapter.
	ImageName() string

	// DefaultPort returns the port the service listens on inside its container.
	DefaultPort() int

	// Protocol returns the primary network protocol for this service.
	Protocol() models.Protocol

	// ContainerEnv returns adapter-specific Docker environment variables.
	// The orchestrator adds the common telemetry variables (API URL, honeypot ID, ingest token).
	ContainerEnv(hp *models.Honeypot) []string

	// ContainerLabels returns Docker labels for orchestration tracking.
	ContainerLabels(hp *models.Honeypot) map[string]string

	// Resources returns the container's resource limits.
	Resources() ResourceLimits

	// NormalizeEvent converts a raw ingest event into a normalized TelemetryEvent.
	NormalizeEvent(raw *models.RawIngestEvent) (*models.TelemetryEvent, error)

	// RotateBanner returns config changes that give the service a new identity
	// (hostname, version banner, product name). seed varies successive rotations.
	RotateBanner(hp *models.Honeypot, seed int) map[string]interface{}

	// HealthCheck verifies the honeypot container is accepting connections.
	HealthCheck(ctx context.Context, hp *models.Honeypot) error

	// Teardown performs any cleanup before container removal.
	Teardown(ctx context.Context, hp *models.Honeypot) error
}

// DeploymentSpec is the computed deployment specification passed to the orchestrator.
type DeploymentSpec struct {
	HoneypotID    uuid.UUID
	ContainerName string
	ImageName     string
	ExternalPort  int
	InternalPort  int
	Env           []string
	Labels        map[string]string
	Network       string
	RestartPolicy string
	Resources     ResourceLimits
}

// ContainerState represents the runtime state of a honeypot container.
type ContainerState struct {
	ContainerID string
	Status      models.HoneypotStatus
	StartedAt   *time.Time
	ExitCode    int
	Error       string
}
