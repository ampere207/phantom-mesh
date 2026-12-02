package telemetry

import (
	"fmt"

	"go.uber.org/zap"

	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/orchestrator"
)

// Ingester normalizes raw ingest events from any honeypot source
// into the unified TelemetryEvent schema.
type Ingester struct {
	registry *orchestrator.Registry
	log      *zap.Logger
}

func NewIngester(registry *orchestrator.Registry, log *zap.Logger) *Ingester {
	return &Ingester{registry: registry, log: log}
}

// Normalize dispatches the raw event to the correct adapter for normalization.
func (i *Ingester) Normalize(raw *models.RawIngestEvent) (*models.TelemetryEvent, error) {
	if raw.Source == "" {
		return nil, fmt.Errorf("raw event missing source field")
	}
	if raw.HoneypotID == "" {
		return nil, fmt.Errorf("raw event missing honeypot_id field")
	}

	// Map source string to HoneypotType.
	hpType := sourceToType(raw.Source)
	adapter, err := i.registry.Get(hpType)
	if err != nil {
		return nil, fmt.Errorf("no adapter for source %q (type=%q): %w", raw.Source, hpType, err)
	}

	event, err := adapter.NormalizeEvent(raw)
	if err != nil {
		return nil, fmt.Errorf("adapter %q normalization failed: %w", raw.Source, err)
	}

	return event, nil
}

// sourceToType maps a raw event source string to a HoneypotType.
func sourceToType(source string) models.HoneypotType {
	switch source {
	case "cowrie":
		return models.HoneypotTypeCowrie
	case "opencanary":
		return models.HoneypotTypeOpenCanary
	case "fake_admin", "fake-admin", "admin", "devops":
		return models.HoneypotTypeFakeAdmin
	case "custom_api", "fake-api", "api", "saas":
		return models.HoneypotTypeCustomAPI
	default:
		return models.HoneypotType(source)
	}
}
