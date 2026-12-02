package orchestrator

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/repositories"
)

// StatusChangeFunc is notified whenever reconciliation changes a honeypot's status.
type StatusChangeFunc func(ctx context.Context, honeypotID, status string)

// LifecycleMonitor runs a background goroutine that periodically checks the
// health of all honeypot containers and reconciles status with the database.
// It is a reconciliation loop: desired state (DB) vs. actual state (Docker + TCP probe).
type LifecycleMonitor struct {
	orchestrator *Orchestrator
	honeypotRepo *repositories.HoneypotRepository
	log          *zap.Logger
	interval     time.Duration
	onChange     StatusChangeFunc
	// failures counts consecutive failed health probes per honeypot.
	failures map[string]int
}

// healthFailureThreshold is how many consecutive failed probes mark a honeypot degraded.
const healthFailureThreshold = 2

// NewLifecycleMonitor creates a monitor with the given reconciliation interval.
func NewLifecycleMonitor(
	orch *Orchestrator,
	honeypotRepo *repositories.HoneypotRepository,
	log *zap.Logger,
	onChange StatusChangeFunc,
) *LifecycleMonitor {
	return &LifecycleMonitor{
		orchestrator: orch,
		honeypotRepo: honeypotRepo,
		log:          log,
		interval:     30 * time.Second,
		onChange:     onChange,
		failures:     map[string]int{},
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
		switch hp.Status {
		case models.HoneypotStatusActive, models.HoneypotStatusDeploying, models.HoneypotStatusDegraded:
		case models.HoneypotStatusStopped, models.HoneypotStatusError:
			// Compose-managed sensors can come back on their own (`docker compose up`).
			if !IsStatic(hp) {
				continue
			}
		default:
			// stopped / error / pending / mutating are left alone.
			continue
		}

		containerState, err := m.orchestrator.ContainerStatus(ctx, hp)
		if err != nil {
			m.log.Warn("lifecycle reconcile: error inspecting container",
				zap.String("honeypot_id", hp.ID.String()), zap.Error(err))
			continue
		}

		desired := containerState.Status
		if desired == models.HoneypotStatusActive {
			// Container is running — is the service actually answering?
			probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			herr := m.orchestrator.HealthCheck(probeCtx, hp)
			cancel()
			key := hp.ID.String()
			if herr != nil {
				m.failures[key]++
				if m.failures[key] >= healthFailureThreshold {
					desired = models.HoneypotStatusDegraded
					m.log.Warn("lifecycle reconcile: health probe failing",
						zap.String("honeypot", hp.Name), zap.Error(herr))
				} else {
					desired = hp.Status
				}
			} else {
				delete(m.failures, key)
			}
		}

		if desired == hp.Status {
			continue
		}

		m.log.Warn("lifecycle reconcile: drift detected",
			zap.String("honeypot_id", hp.ID.String()),
			zap.String("db_status", string(hp.Status)),
			zap.String("actual_status", string(desired)),
		)
		containerID := hp.ContainerID
		if containerState.ContainerID != "" {
			containerID = containerState.ContainerID
		}
		if err := m.honeypotRepo.UpdateStatus(ctx, hp.ID, desired, containerID); err != nil {
			m.log.Warn("lifecycle reconcile: status update failed", zap.Error(err))
			continue
		}
		if m.onChange != nil {
			m.onChange(ctx, hp.ID.String(), string(desired))
		}
	}
}
