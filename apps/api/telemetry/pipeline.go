package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/phantommesh/api/intelligence"
	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/orchestrator"
	"github.com/phantommesh/api/repositories"
)

// Pipeline is the telemetry ingestion and processing pipeline.
// It consumes raw events from honeypot adapters, normalizes them,
// persists them, updates session state, and publishes to the event bus.
type Pipeline struct {
	log          *zap.Logger
	registry     *orchestrator.Registry
	eventRepo    *repositories.EventRepository
	sessionRepo  *repositories.SessionRepository
	honeypotRepo *repositories.HoneypotRepository
	neo4j        *repositories.Neo4jClient
	redis          *redis.Client
	publisher      *Publisher
	ingester       *Ingester
	fingerprinter  *intelligence.Fingerprinter
	gemini         *intelligence.GeminiService
	adaptiveEngine *AdaptiveEngine
	orchestrator   *orchestrator.Orchestrator
}

// NewPipeline constructs a telemetry pipeline with all required dependencies.
func NewPipeline(
	log *zap.Logger,
	registry *orchestrator.Registry,
	eventRepo *repositories.EventRepository,
	sessionRepo *repositories.SessionRepository,
	honeypotRepo *repositories.HoneypotRepository,
	neo4j *repositories.Neo4jClient,
	redisClient *redis.Client,
	orch *orchestrator.Orchestrator,
) *Pipeline {
	publisher := NewPublisher(redisClient, log)
	ingester := NewIngester(registry, log)
	fingerprinter := intelligence.NewFingerprinter()
	gemini := intelligence.NewGeminiService()
	adaptive := NewAdaptiveEngine(orch, log)

	return &Pipeline{
		log:            log,
		registry:       registry,
		eventRepo:      eventRepo,
		sessionRepo:    sessionRepo,
		honeypotRepo:   honeypotRepo,
		neo4j:          neo4j,
		redis:          redisClient,
		publisher:      publisher,
		ingester:       ingester,
		fingerprinter:  fingerprinter,
		gemini:         gemini,
		adaptiveEngine: adaptive,
		orchestrator:   orch,
	}
}

// Publisher returns the event publisher for use in API handlers.
func (p *Pipeline) Publisher() *Publisher {
	return p.publisher
}

// Ingest processes a raw event payload from a honeypot adapter.
// This is the entry point for all incoming telemetry.
func (p *Pipeline) Ingest(ctx context.Context, raw *models.RawIngestEvent) error {
	// Normalize the raw event into the unified schema.
	event, err := p.ingester.Normalize(raw)
	if err != nil {
		return fmt.Errorf("normalizing event: %w", err)
	}

	// Resolve or create the session for this event.
	session, err := p.resolveSession(ctx, event, raw)
	if err != nil {
		p.log.Warn("failed to resolve session", zap.Error(err))
		// Continue — we still want to persist the event.
	} else {
		event.SessionID = session.ID
	}

	// Persist the telemetry event.
	if err := p.eventRepo.Insert(ctx, event); err != nil {
		p.log.Error("failed to persist telemetry event", zap.Error(err))
		return fmt.Errorf("persisting event: %w", err)
	}

	// Update honeypot interaction counters.
	go func() {
		gCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = p.honeypotRepo.IncrementInteraction(gCtx, event.HoneypotID)
	}()

	// Update session activity.
	if session != nil {
		go func() {
			gCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = p.sessionRepo.UpdateActivity(gCtx, session)
		}()
	}

	// Record interaction in Neo4j behavioral graph.
	go func() {
		gCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if session != nil {
			_ = p.neo4j.RecordInteraction(gCtx, session.ID.String(), event.HoneypotID.String(), string(event.EventType))
		}
	}()

	// 7. Publish to the live event bus for WebSocket clients.
	go func() {
		gCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := p.publisher.PublishEvent(gCtx, event); err != nil {
			p.log.Warn("failed to publish event to bus", zap.Error(err))
		}
	}()

	// 8. Dynamic Intelligence Enrichment & Adaptive Response (Phase 2)
	go func() {
		gCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if session != nil {
			// Fetch session history for better fingerprinting
			events, _ := p.eventRepo.ListBySession(gCtx, session.ID, 100)
			
			// Update intelligence findings
			hash := p.fingerprinter.ComputeHash(session, events)
			sophistication := p.fingerprinter.ClassifyAttacker(session, events)
			score := p.fingerprinter.CalculateThreatScore(session, events)
			
			session.UpdateFingerprint(hash, sophistication, score)
			
			// Generate AI summary
			p.log.Info("enriching session with AI intelligence", zap.String("session_id", session.ID.String()))
			if summary, err := p.gemini.SummarizeSession(gCtx, session, events); err == nil {
				session.BehavioralSummary = summary
				p.log.Info("session summary generated", zap.String("session_id", session.ID.String()))
			}

			_ = p.sessionRepo.UpdateActivity(gCtx, session) // Persist updated metrics

			// Trigger Adaptive Response
			if err := p.adaptiveEngine.HandleEvent(gCtx, event, session); err != nil {
				p.log.Error("adaptive engine failed to react", zap.Error(err))
			}
		}
	}()

	return nil
}

// resolveSession finds an existing active session for the attacker IP + honeypot combo,
// or creates a new session if none exists.
func (p *Pipeline) resolveSession(ctx context.Context, event *models.TelemetryEvent, raw *models.RawIngestEvent) (*models.Session, error) {
	// Check Redis for an active session key.
	sessionKey := fmt.Sprintf("pm:session:active:%s:%s", event.HoneypotID, event.AttackerIP)
	sessionIDStr, err := p.redis.Get(ctx, sessionKey).Result()

	if err == nil {
		// Existing session found in Redis.
		sid, parseErr := uuid.Parse(sessionIDStr)
		if parseErr == nil {
			return &models.Session{ID: sid}, nil
		}
	}

	// No active session — create a new one.
	session := &models.Session{
		ID:           uuid.New(),
		HoneypotID:   event.HoneypotID,
		AttackerIP:   event.AttackerIP,
		Protocol:     event.Protocol,
		Status:       models.SessionStatusActive,
		Username:     event.Username,
		Password:     event.Password,
		ThreatScore:  computeInitialThreatScore(event),
	}

	if err := p.sessionRepo.Create(ctx, session); err != nil {
		return nil, fmt.Errorf("creating session: %w", err)
	}

	// Cache the session ID in Redis with a 4-hour TTL.
	_ = p.redis.Set(ctx, sessionKey, session.ID.String(), 4*time.Hour).Err()

	// Register attacker in Neo4j behavioral graph.
	go func() {
		gCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if mergeErr := p.neo4j.MergeAttackerNode(gCtx, session.AttackerIP, session.ID.String()); mergeErr != nil {
			p.log.Warn("failed to merge attacker node in graph", zap.Error(mergeErr))
		}
	}()

	// Publish new session event to the bus.
	go func() {
		gCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if pubErr := p.publisher.PublishSession(gCtx, session); pubErr != nil {
			p.log.Warn("failed to publish new session event", zap.Error(pubErr))
		}
	}()

	return session, nil
}

// IngestRawJSON parses and ingests a raw JSON event payload.
// Used by the HTTP telemetry ingest endpoint.
func (p *Pipeline) IngestRawJSON(ctx context.Context, data []byte) error {
	var raw models.RawIngestEvent
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("unmarshaling raw event: %w", err)
	}
	if raw.Timestamp.IsZero() {
		raw.Timestamp = time.Now().UTC()
	}
	return p.Ingest(ctx, &raw)
}

// computeInitialThreatScore assigns a baseline threat score based on the first event type.
func computeInitialThreatScore(event *models.TelemetryEvent) int {
	switch event.EventType {
	case models.EventTypeAuthentication:
		return 30
	case models.EventTypeCommand:
		return 50
	case models.EventTypeFileDownload:
		return 80
	case models.EventTypePortScan:
		return 70
	default:
		return 10
	}
}
