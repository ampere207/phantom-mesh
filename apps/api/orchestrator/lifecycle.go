package orchestrator

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/repositories"
)

// LifecycleMonitor runs a background goroutine that periodically checks the
// health of all active honeypot containers and reconciles status with the database.
type LifecycleMonitor struct {
	orchestrator *Orchestrator
	honeypotRepo *repositories.HoneypotRepository
	log          *zap.Logger
	interval     time.Duration
}

// NewLifecycleMonitor creates a monitor with the given reconciliation interval.
func NewLifecycleMonitor(
	orch *Orchestrator,
	honeypotRepo *repositories.HoneypotRepository,
	log *zap.Logger,
) *LifecycleMonitor {
	return &LifecycleMonitor{
		orchestrator: orch,
		honeypotRepo: honeypotRepo,
		log:          log,
		interval:     30 * time.Second,
	}
}

// Start begins the background reconciliation loop.
// It respects context cancellation for clean shutdown.
func (m *LifecycleMonitor) Start(ctx context.Context) {
	m.log.Info("lifecycle monitor started", zap.Duration("interval", m.interval))

	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			m.log.Info("lifecycle monitor shutting down")
			return
		case <-ticker.C:
			m.reconcile(ctx)
		}
	}
}

// reconcile checks all DB-registered honeypots against their actual container state.
func (m *LifecycleMonitor) reconcile(ctx context.Context) {
	honeypots, err := m.honeypotRepo.List(ctx)
	if err != nil {
		m.log.Error("lifecycle reconcile: failed to list honeypots", zap.Error(err))
		return
	}

	for _, hp := range honeypots {
		// Only check honeypots that should be running.
		if hp.Status != models.HoneypotStatusActive && hp.Status != models.HoneypotStatusDeploying {
			continue
		}

		containerState, err := m.orchestrator.GetContainerStatus(ctx, hp.ID)
		if err != nil {
			m.log.Warn("lifecycle reconcile: error inspecting container",
				zap.String("honeypot_id", hp.ID.String()),
				zap.Error(err),
			)
			continue
		}

		// Detect drift: DB says active but container is gone/stopped.
		if containerState.Status != models.HoneypotStatusActive &&
			containerState.Status != models.HoneypotStatusDeploying {
			m.log.Warn("lifecycle reconcile: drift detected — container not active",
				zap.String("honeypot_id", hp.ID.String()),
				zap.String("db_status", string(hp.Status)),
				zap.String("actual_status", string(containerState.Status)),
			)
			_ = m.honeypotRepo.UpdateStatus(ctx, hp.ID, containerState.Status, hp.ContainerID)
		}
	}
}
