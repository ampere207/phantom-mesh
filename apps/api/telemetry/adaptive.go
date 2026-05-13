package telemetry

import (
	"context"
	"fmt"

	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/orchestrator"
	"go.uber.org/zap"
)

// AdaptiveEngine listens to telemetry and mutates infrastructure in real-time.
type AdaptiveEngine struct {
	orchestrator *orchestrator.Orchestrator
	logger       *zap.Logger
}

func NewAdaptiveEngine(orch *orchestrator.Orchestrator, logger *zap.Logger) *AdaptiveEngine {
	return &AdaptiveEngine{
		orchestrator: orch,
		logger:       logger,
	}
}

// HandleEvent processes an incoming telemetry event and decides if mutation is required.
func (e *AdaptiveEngine) HandleEvent(ctx context.Context, event *models.TelemetryEvent, session *models.Session) error {
	// Rule 1: Aggressive Port Scanning -> Deploy Decoys
	if event.EventType == models.EventTypePortScan && event.Severity == models.SeverityHigh {
		e.logger.Info("adaptive: port scan detected, deploying decoys", 
			zap.String("attacker", session.AttackerIP))
		
		return e.deployDecoys(ctx, session)
	}

	// Rule 2: Successful Login (Interactive) -> Expose Fake Admin
	if event.EventType == models.EventTypeAuthentication && event.Payload["status"] == "success" {
		e.logger.Info("adaptive: interactive session started, mutating infrastructure", 
			zap.String("session", session.ID.String()))
		
		return e.exposeFakeInfrastructure(ctx, session)
	}

	// Rule 3: Exploit Attempt -> Rotate Banners
	if event.Severity == models.SeverityCritical {
		e.logger.Info("adaptive: critical event detected, rotating service banners", 
			zap.String("attacker", session.AttackerIP))
		
		return e.rotateBanners(ctx)
	}

	return nil
}

func (e *AdaptiveEngine) deployDecoys(ctx context.Context, s *models.Session) error {
	// Deploy 2-3 random deceptive services to confuse the scan
	templates := []string{"opencanary", "fake-admin"}
	for _, t := range templates {
		name := fmt.Sprintf("decoy-%s-%s", t, s.ID.String()[:8])
		_, err := e.orchestrator.DeployHoneypot(ctx, t, name)
		if err != nil {
			e.logger.Error("failed to deploy decoy", zap.Error(err))
		}
	}
	return nil
}

func (e *AdaptiveEngine) exposeFakeInfrastructure(ctx context.Context, s *models.Session) error {
	// Deploy a fake internal portal that "appears" to be linked to the compromised host
	name := fmt.Sprintf("internal-ops-%s", s.ID.String()[:8])
	_, err := e.orchestrator.DeployHoneypot(ctx, "fake-admin", name)
	return err
}

func (e *AdaptiveEngine) rotateBanners(ctx context.Context) error {
	// In a real implementation, this would trigger a 'docker exec' or 'container update'
	// to change MOTD or service banners.
	e.logger.Debug("mutation: rotation triggered")
	return nil
}
