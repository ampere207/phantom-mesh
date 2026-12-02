package telemetry

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/phantommesh/api/core/config"
	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/orchestrator"
	"github.com/phantommesh/api/repositories"
)

// AdaptiveEngine listens to telemetry and mutates infrastructure in real-time.
//
// Rules:
//  1. Port scan (high severity)     → deploy extra decoys (OpenCanary + fake admin)
//  2. Successful login               → expose a fake "internal-ops" admin portal
//  3. Critical event (e.g. download) → rotate the attacked honeypot's banners once the
//     attacker's sessions on it have ended (recreating the container mid-session would
//     drop the attacker's connection and reveal the deception). Their reconnaissance
//     is stale the next time they look.
//
// Every rule has a cooldown, and decoys are capped and expire, so a long scan
// cannot make the engine spawn containers without bound.
type AdaptiveEngine struct {
	cfg          config.AdaptiveConfig
	orchestrator *orchestrator.Orchestrator
	honeypotRepo *repositories.HoneypotRepository
	sessionRepo  *repositories.SessionRepository
	redis        *redis.Client
	publisher    *Publisher
	logger       *zap.Logger
}

func NewAdaptiveEngine(
	cfg config.AdaptiveConfig,
	orch *orchestrator.Orchestrator,
	honeypotRepo *repositories.HoneypotRepository,
	sessionRepo *repositories.SessionRepository,
	redisClient *redis.Client,
	publisher *Publisher,
	logger *zap.Logger,
) *AdaptiveEngine {
	return &AdaptiveEngine{
		cfg:          cfg,
		orchestrator: orch,
		honeypotRepo: honeypotRepo,
		sessionRepo:  sessionRepo,
		redis:        redisClient,
		publisher:    publisher,
		logger:       logger,
	}
}

// HandleEvent processes an incoming telemetry event and decides if mutation is required.
func (e *AdaptiveEngine) HandleEvent(ctx context.Context, event *models.TelemetryEvent, session *models.Session) error {
	if !e.cfg.Enabled || session == nil {
		return nil
	}

	// Rule 1: Aggressive port scanning → deploy decoys.
	if event.EventType == models.EventTypePortScan && severityRank(event.Severity) >= severityRank(models.SeverityHigh) {
		return e.deployDecoys(ctx, session)
	}

	// Rule 2: Successful login (interactive attacker) → expose fake internal infrastructure.
	if event.EventType == models.EventTypeAuthentication && event.AuthSuccess != nil && *event.AuthSuccess {
		return e.exposeFakeInfrastructure(ctx, session)
	}

	// Rule 3: Critical activity → rotate the attacked service's banners.
	if event.Severity == models.SeverityCritical {
		return e.rotateBanners(ctx, event.HoneypotID, session)
	}

	return nil
}

// acquire takes a cooldown slot; false means the rule fired recently.
func (e *AdaptiveEngine) acquire(ctx context.Context, key string, ttl time.Duration) bool {
	ok, err := e.redis.SetNX(ctx, key, time.Now().Unix(), ttl).Result()
	if err != nil {
		e.logger.Warn("adaptive: cooldown check failed", zap.String("key", key), zap.Error(err))
		return false
	}
	return ok
}

// freeSlots returns how many more adaptive decoys may run.
func (e *AdaptiveEngine) freeSlots(ctx context.Context) int {
	running, err := e.honeypotRepo.ListRunningWithTag(ctx, orchestrator.TagAdaptive)
	if err != nil {
		e.logger.Warn("adaptive: counting decoys failed", zap.Error(err))
		return 0
	}
	return e.cfg.MaxActiveDecoys - len(running)
}

func (e *AdaptiveEngine) deployDecoys(ctx context.Context, s *models.Session) error {
	if !e.acquire(ctx, "pm:adaptive:decoys:"+s.AttackerIP, e.cfg.DecoyCooldown) {
		return nil
	}
	slots := e.freeSlots(ctx)
	if slots <= 0 {
		e.logger.Info("adaptive: decoy cap reached, not deploying", zap.Int("max", e.cfg.MaxActiveDecoys))
		return nil
	}

	e.logger.Info("adaptive: port scan detected, deploying decoys", zap.String("attacker", s.AttackerIP))
	templates := []models.HoneypotType{models.HoneypotTypeOpenCanary, models.HoneypotTypeFakeAdmin}
	for i, t := range templates {
		if i >= slots {
			break
		}
		name := fmt.Sprintf("decoy-%s-%s", t, s.ID.String()[:8])
		hp, err := e.orchestrator.DeployHoneypot(ctx, t, name,
			[]string{orchestrator.TagAdaptive, "dynamic", "trigger:port_scan", "attacker:" + s.AttackerIP}, nil)
		if err != nil {
			e.logger.Error("adaptive: failed to deploy decoy", zap.String("type", string(t)), zap.Error(err))
			continue
		}
		_ = e.publisher.PublishStatusUpdate(ctx, hp.ID.String(), string(hp.Status))
	}
	return nil
}

func (e *AdaptiveEngine) exposeFakeInfrastructure(ctx context.Context, s *models.Session) error {
	if !e.acquire(ctx, "pm:adaptive:expose:"+s.ID.String(), e.cfg.DecoyTTL) {
		return nil
	}
	if e.freeSlots(ctx) <= 0 {
		e.logger.Info("adaptive: decoy cap reached, not exposing fake infrastructure")
		return nil
	}

	e.logger.Info("adaptive: interactive session started, exposing fake internal portal",
		zap.String("session", s.ID.String()))
	name := fmt.Sprintf("internal-ops-%s", s.ID.String()[:8])
	hp, err := e.orchestrator.DeployHoneypot(ctx, models.HoneypotTypeFakeAdmin, name,
		[]string{orchestrator.TagAdaptive, "dynamic", "trigger:login_success", "attacker:" + s.AttackerIP},
		map[string]interface{}{"app_name": "InternalOps Dashboard (internal)"})
	if err != nil {
		return err
	}
	return e.publisher.PublishStatusUpdate(ctx, hp.ID.String(), string(hp.Status))
}

const pendingRotationKey = "pm:adaptive:rotation:pending"

// rotateBanners queues a banner rotation for the attacked honeypot. The janitor
// applies it once no attacker session on that honeypot is active.
func (e *AdaptiveEngine) rotateBanners(ctx context.Context, honeypotID uuid.UUID, s *models.Session) error {
	if !e.acquire(ctx, "pm:adaptive:rotate:"+honeypotID.String(), e.cfg.RotationCooldown) {
		return nil
	}
	e.logger.Info("adaptive: critical event detected, banner rotation queued",
		zap.String("attacker", s.AttackerIP), zap.String("honeypot_id", honeypotID.String()))
	return e.redis.HSetNX(ctx, pendingRotationKey, honeypotID.String(), time.Now().Unix()).Err()
}

// applyPendingRotations rotates queued honeypots whose attackers have left
// (or that have waited longer than maxRotationDelay).
func (e *AdaptiveEngine) applyPendingRotations(ctx context.Context) {
	const maxRotationDelay = 30 * time.Minute
	pending, err := e.redis.HGetAll(ctx, pendingRotationKey).Result()
	if err != nil || len(pending) == 0 {
		return
	}
	for idStr, queuedAt := range pending {
		id, err := uuid.Parse(idStr)
		if err != nil {
			e.redis.HDel(ctx, pendingRotationKey, idStr)
			continue
		}
		var queued int64
		fmt.Sscan(queuedAt, &queued)
		active, err := e.sessionRepo.CountActiveByHoneypot(ctx, id)
		if err != nil {
			continue
		}
		if active > 0 && time.Since(time.Unix(queued, 0)) < maxRotationDelay {
			continue // attacker still connected — wait
		}

		changes, err := e.orchestrator.RotateBanner(ctx, id, int(time.Now().Unix()))
		e.redis.HDel(ctx, pendingRotationKey, idStr)
		if err != nil {
			e.logger.Warn("adaptive: banner rotation failed", zap.String("honeypot_id", idStr), zap.Error(err))
			continue
		}
		_ = e.orchestrator.Mutate(ctx, id, map[string]interface{}{"tags": []string{"banner-rotated"}})
		_ = e.publisher.PublishStatusUpdate(ctx, idStr, string(models.HoneypotStatusActive))
		e.logger.Info("adaptive: banners rotated", zap.String("honeypot_id", idStr), zap.Any("changes", changes))
	}
}

// StartDecoyJanitor periodically stops adaptive decoys older than the decoy TTL,
// so the mesh shrinks back once an attacker moves on, and applies queued banner rotations.
func (e *AdaptiveEngine) StartDecoyJanitor(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.expireDecoys(ctx)
			e.applyPendingRotations(ctx)
		}
	}
}

func (e *AdaptiveEngine) expireDecoys(ctx context.Context) {
	decoys, err := e.honeypotRepo.ListRunningWithTag(ctx, orchestrator.TagAdaptive)
	if err != nil {
		e.logger.Warn("decoy janitor: listing decoys failed", zap.Error(err))
		return
	}
	cutoff := time.Now().Add(-e.cfg.DecoyTTL)
	for _, hp := range decoys {
		started := hp.CreatedAt
		if hp.LastInteraction != nil && hp.LastInteraction.After(started) {
			started = *hp.LastInteraction // keep decoys an attacker is still touching
		}
		if started.After(cutoff) {
			continue
		}
		if err := e.orchestrator.Stop(ctx, hp.ID); err != nil {
			e.logger.Warn("decoy janitor: stop failed", zap.String("honeypot_id", hp.ID.String()), zap.Error(err))
			continue
		}
		e.logger.Info("decoy janitor: expired adaptive decoy", zap.String("name", hp.Name))
		_ = e.publisher.PublishStatusUpdate(ctx, hp.ID.String(), string(models.HoneypotStatusStopped))
	}
}
