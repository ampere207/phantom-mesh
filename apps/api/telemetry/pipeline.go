package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/phantommesh/api/core/config"
	"github.com/phantommesh/api/intelligence"
	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/orchestrator"
	"github.com/phantommesh/api/repositories"
)

// ErrUnknownHoneypot is returned when telemetry names a honeypot that is not registered.
var ErrUnknownHoneypot = errors.New("unknown honeypot_id")

const sessionKeyTTL = 4 * time.Hour

// Pipeline is the telemetry ingestion and processing pipeline.
// It consumes raw events from honeypot adapters, normalizes them,
// persists them, updates session state, and publishes to the event bus.
type Pipeline struct {
	cfg            *config.Config
	log            *zap.Logger
	registry       *orchestrator.Registry
	eventRepo      *repositories.EventRepository
	sessionRepo    *repositories.SessionRepository
	honeypotRepo   *repositories.HoneypotRepository
	intelRepo      *repositories.IntelRepository
	neo4j          *repositories.Neo4jClient
	redis          *redis.Client
	publisher      *Publisher
	ingester       *Ingester
	fingerprinter  *intelligence.Fingerprinter
	gemini         *intelligence.GeminiService
	geoip          *intelligence.GeoIPService
	alerts         *AlertEngine
	adaptiveEngine *AdaptiveEngine
	orchestrator   *orchestrator.Orchestrator

	// knownHoneypots caches honeypot IDs that passed the existence check.
	knownMu        sync.Mutex
	knownHoneypots map[uuid.UUID]time.Time

	// sessionLocks serializes enrichment per session (striped to bound memory).
	sessionLocks [64]sync.Mutex
}

// NewPipeline constructs a telemetry pipeline with all required dependencies.
func NewPipeline(
	cfg *config.Config,
	log *zap.Logger,
	registry *orchestrator.Registry,
	eventRepo *repositories.EventRepository,
	sessionRepo *repositories.SessionRepository,
	honeypotRepo *repositories.HoneypotRepository,
	alertRepo *repositories.AlertRepository,
	intelRepo *repositories.IntelRepository,
	neo4j *repositories.Neo4jClient,
	redisClient *redis.Client,
	orch *orchestrator.Orchestrator,
) *Pipeline {
	publisher := NewPublisher(redisClient, log)

	return &Pipeline{
		cfg:            cfg,
		log:            log,
		registry:       registry,
		eventRepo:      eventRepo,
		sessionRepo:    sessionRepo,
		honeypotRepo:   honeypotRepo,
		intelRepo:      intelRepo,
		neo4j:          neo4j,
		redis:          redisClient,
		publisher:      publisher,
		ingester:       NewIngester(registry, log),
		fingerprinter:  intelligence.NewFingerprinter(),
		gemini:         intelligence.NewGeminiService(cfg.Gemini),
		geoip:          intelligence.NewGeoIPService(cfg.GeoIP),
		alerts:         NewAlertEngine(cfg.Alerts, alertRepo, intelRepo, publisher, log),
		adaptiveEngine: NewAdaptiveEngine(cfg.Adaptive, orch, honeypotRepo, sessionRepo, redisClient, publisher, log),
		orchestrator:   orch,
		knownHoneypots: map[uuid.UUID]time.Time{},
	}
}

// Publisher returns the event publisher for use in API handlers.
func (p *Pipeline) Publisher() *Publisher { return p.publisher }

// Adaptive returns the adaptive deception engine.
func (p *Pipeline) Adaptive() *AdaptiveEngine { return p.adaptiveEngine }

// GeminiEnabled reports whether AI summaries use a real model.
func (p *Pipeline) GeminiEnabled() bool { return p.gemini.Enabled() }

// Ingest processes a raw event payload from a honeypot adapter.
// This is the entry point for all incoming telemetry.
func (p *Pipeline) Ingest(ctx context.Context, raw *models.RawIngestEvent) error {
	if raw.HoneypotID == "" {
		return fmt.Errorf("raw event missing honeypot_id field")
	}
	hpID, err := uuid.Parse(raw.HoneypotID)
	if err != nil {
		return fmt.Errorf("invalid honeypot_id: %w", err)
	}
	if !p.honeypotKnown(ctx, hpID) {
		return fmt.Errorf("%w: %s", ErrUnknownHoneypot, raw.HoneypotID)
	}

	// Normalize the raw event into the unified schema.
	event, err := p.ingester.Normalize(raw)
	if err != nil {
		return fmt.Errorf("normalizing event: %w", err)
	}
	if event.Timestamp.IsZero() || event.Timestamp.After(time.Now().Add(5*time.Minute)) {
		event.Timestamp = time.Now().UTC()
	}

	return p.process(ctx, event)
}

// process persists a normalized event and runs every downstream stage.
func (p *Pipeline) process(ctx context.Context, event *models.TelemetryEvent) error {
	// Resolve or create the session for this event.
	var session *models.Session
	if event.AttackerIP != "" {
		s, err := p.resolveSession(ctx, event)
		if err != nil {
			p.log.Warn("failed to resolve session", zap.Error(err))
			// Continue — we still want to persist the event.
		} else {
			session = s
			event.SessionID = s.ID
		}
	}

	// Persist the telemetry event. This is the only synchronous write that must succeed.
	if err := p.eventRepo.Insert(ctx, event); err != nil {
		p.log.Error("failed to persist telemetry event", zap.Error(err))
		return fmt.Errorf("persisting event: %w", err)
	}

	// Capture client identity on the session (synchronous so enrichment sees it).
	if session != nil && (event.UserAgent != "" || event.ClientVersion != "" || event.Username != "") {
		var user, pass string
		if event.EventType == models.EventTypeAuthentication {
			user, pass = event.Username, event.Password
		}
		if err := p.sessionRepo.UpdateIdentity(ctx, session.ID, event.UserAgent, event.ClientVersion, user, pass); err != nil {
			p.log.Warn("failed to update session identity", zap.Error(err))
		}
	}

	// Counters, graph and live feed run off the request path.
	go p.bookkeeping(event, session)

	// Intelligence enrichment, alerting, scan correlation and adaptive response.
	go p.enrich(event, session)

	return nil
}

func (p *Pipeline) bookkeeping(event *models.TelemetryEvent, session *models.Session) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := p.honeypotRepo.IncrementInteraction(ctx, event.HoneypotID); err != nil {
		p.log.Warn("failed to increment honeypot interactions", zap.Error(err))
	}
	if session != nil {
		if err := p.sessionRepo.TouchActivity(ctx, session.ID); err != nil {
			p.log.Warn("failed to update session activity", zap.Error(err))
		}
		if err := p.neo4j.RecordInteraction(ctx, session.ID.String(), event.HoneypotID.String(), string(event.EventType)); err != nil {
			p.log.Warn("failed to record interaction in graph", zap.Error(err))
		}
	}
	if err := p.publisher.PublishEvent(ctx, event); err != nil {
		p.log.Warn("failed to publish event to bus", zap.Error(err))
	}
}

// enrich runs fingerprinting, AI summary, alerting and the adaptive engine.
func (p *Pipeline) enrich(event *models.TelemetryEvent, session *models.Session) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if session != nil {
		lock := p.lockFor(session.ID)
		lock.Lock()
		defer lock.Unlock()

		// Reload: the cached session only knows its ID; identity fields and the
		// previous score live in Postgres.
		fresh, err := p.sessionRepo.GetByID(ctx, session.ID)
		if err != nil {
			p.log.Warn("enrichment: loading session failed", zap.Error(err))
		} else {
			session = fresh
		}
	}

	var prevScore int
	if session != nil {
		prevScore = session.ThreatScore
		events, err := p.eventRepo.ListBySessionChronological(ctx, session.ID, 200)
		if err != nil {
			p.log.Warn("enrichment: loading events failed", zap.Error(err))
		} else {
			p.updateIntelligence(ctx, session, events)
		}
	}

	// Alerts.
	p.alerts.Evaluate(ctx, event, session, prevScore)

	// Cross-honeypot scan correlation (may synthesize a port_scan event).
	if scan := p.correlateScan(ctx, event); scan != nil {
		p.alerts.Evaluate(ctx, scan, session, prevScore)
		if err := p.adaptiveEngine.HandleEvent(ctx, scan, session); err != nil {
			p.log.Error("adaptive engine failed to react to correlated scan", zap.Error(err))
		}
	}

	// Adaptive response.
	if err := p.adaptiveEngine.HandleEvent(ctx, event, session); err != nil {
		p.log.Error("adaptive engine failed to react", zap.Error(err))
	}
}

func (p *Pipeline) updateIntelligence(ctx context.Context, session *models.Session, events []*models.TelemetryEvent) {
	session.Fingerprint = p.fingerprinter.ComputeHash(session, events)
	session.Sophistication = p.fingerprinter.ClassifyAttacker(session, events)
	session.ThreatScore = p.fingerprinter.CalculateThreatScore(session, events)

	tags := make([]string, 0, len(session.Tags)+2)
	for _, t := range session.Tags {
		if !strings.HasPrefix(t, "fp:") && !strings.HasPrefix(t, "soph:") {
			tags = append(tags, t)
		}
	}
	if session.Fingerprint != "" {
		tags = append(tags, "fp:"+session.Fingerprint[:16])
	}
	session.Tags = append(tags, "soph:"+session.Sophistication)

	// AI summary, throttled to one model call per session per interval.
	if p.shouldSummarize(ctx, session) {
		summary, fromModel, err := p.gemini.SummarizeSession(ctx, session, events)
		if err != nil {
			p.log.Warn("AI summary failed, using heuristic summary", zap.Error(err))
		}
		session.BehavioralSummary = summary
		if fromModel {
			p.log.Info("session summary generated by Gemini", zap.String("session_id", session.ID.String()))
		}
	} else if session.BehavioralSummary == "" {
		session.BehavioralSummary = intelligence.HeuristicSummary(session, events)
	}

	if err := p.sessionRepo.UpdateIntelligence(ctx, session); err != nil {
		p.log.Error("failed to persist session intelligence", zap.Error(err))
		return
	}

	if err := p.intelRepo.UpsertFingerprint(ctx, p.fingerprinter.BuildProfile(session, events)); err != nil {
		p.log.Warn("failed to store attacker fingerprint", zap.Error(err))
	}
	if session.Fingerprint != "" {
		if err := p.neo4j.LinkFingerprint(ctx, session.ID.String(), session.Fingerprint, session.Sophistication); err != nil {
			p.log.Warn("failed to link fingerprint in graph", zap.Error(err))
		}
	}
	if err := p.publisher.PublishSession(ctx, session); err != nil {
		p.log.Warn("failed to publish session update", zap.Error(err))
	}
}

// shouldSummarize allows one summary per session per GEMINI_MIN_INTERVAL.
// Without a model configured the heuristic is cheap, so it always runs.
func (p *Pipeline) shouldSummarize(ctx context.Context, s *models.Session) bool {
	if !p.gemini.Enabled() {
		return true
	}
	ok, err := p.redis.SetNX(ctx, "pm:summary:"+s.ID.String(), 1, p.cfg.Gemini.MinInterval).Result()
	return err == nil && ok
}

// correlateScan detects one IP touching several honeypots within a short window —
// a port scan across the deception network, even when no single sensor saw it as one.
func (p *Pipeline) correlateScan(ctx context.Context, event *models.TelemetryEvent) *models.TelemetryEvent {
	if event.AttackerIP == "" || event.EventType == models.EventTypePortScan || p.cfg.Telemetry.ScanThreshold < 2 {
		return nil
	}
	key := "pm:scan:" + event.AttackerIP
	pipe := p.redis.TxPipeline()
	pipe.SAdd(ctx, key, event.HoneypotID.String())
	pipe.Expire(ctx, key, p.cfg.Telemetry.ScanWindow)
	card := pipe.SCard(ctx, key)
	if _, err := pipe.Exec(ctx); err != nil {
		return nil
	}
	if card.Val() < int64(p.cfg.Telemetry.ScanThreshold) {
		return nil
	}
	fired, err := p.redis.SetNX(ctx, "pm:scan:fired:"+event.AttackerIP, 1, p.cfg.Telemetry.ScanWindow*5).Result()
	if err != nil || !fired {
		return nil
	}

	scan := &models.TelemetryEvent{
		ID:          uuid.New(),
		SessionID:   event.SessionID,
		HoneypotID:  event.HoneypotID,
		Source:      "correlation",
		EventType:   models.EventTypePortScan,
		Severity:    models.SeverityHigh,
		AttackerIP:  event.AttackerIP,
		Protocol:    event.Protocol,
		Payload:     map[string]interface{}{"honeypots_touched": card.Val(), "window_seconds": p.cfg.Telemetry.ScanWindow.Seconds()},
		MITRETactic: "Reconnaissance",
		MITRETech:   "T1046",
		Raw:         fmt.Sprintf("correlated scan: %d honeypots in %s", card.Val(), p.cfg.Telemetry.ScanWindow),
		Timestamp:   time.Now().UTC(),
	}
	if err := p.eventRepo.Insert(ctx, scan); err != nil {
		p.log.Warn("failed to store correlated scan event", zap.Error(err))
		return nil
	}
	p.log.Info("cross-honeypot scan correlated", zap.String("attacker", event.AttackerIP), zap.Int64("honeypots", card.Val()))
	_ = p.publisher.PublishEvent(ctx, scan)
	return scan
}

func sessionKey(honeypotID uuid.UUID, ip string) string {
	return fmt.Sprintf("pm:session:active:%s:%s", honeypotID, ip)
}

// resolveSession finds the active session for the attacker IP + honeypot pair,
// or creates a new one. Redis maps the pair to a session ID; the mapping is
// claimed with SETNX so concurrent events from one attacker share one session.
func (p *Pipeline) resolveSession(ctx context.Context, event *models.TelemetryEvent) (*models.Session, error) {
	key := sessionKey(event.HoneypotID, event.AttackerIP)

	for attempt := 0; attempt < 4; attempt++ {
		if sessionIDStr, err := p.redis.Get(ctx, key).Result(); err == nil {
			if s, ok := p.loadClaimedSession(ctx, key, sessionIDStr); ok {
				p.redis.Expire(ctx, key, sessionKeyTTL)
				return s, nil
			}
			// The mapping points at a closed or vanished session — clear it and claim anew.
			p.compareAndDelete(ctx, key, sessionIDStr)
		}

		newID := uuid.New()
		claimed, err := p.redis.SetNX(ctx, key, newID.String(), sessionKeyTTL).Result()
		if err != nil {
			return nil, fmt.Errorf("claiming session key: %w", err)
		}
		if !claimed {
			continue // another event won the race; use its session
		}
		s, err := p.createSession(ctx, newID, event)
		if err != nil {
			p.compareAndDelete(ctx, key, newID.String())
			return nil, err
		}
		return s, nil
	}
	return nil, fmt.Errorf("could not resolve session for %s", event.AttackerIP)
}

// loadClaimedSession loads the session a Redis key points to. A just-claimed
// session may not be in Postgres yet, so a missing row is retried briefly.
func (p *Pipeline) loadClaimedSession(ctx context.Context, key, idStr string) (*models.Session, bool) {
	sid, err := uuid.Parse(idStr)
	if err != nil {
		return nil, false
	}
	for i := 0; i < 20; i++ {
		s, err := p.sessionRepo.GetByID(ctx, sid)
		if err == nil {
			return s, s.Status == models.SessionStatusActive
		}
		if !errors.Is(err, repositories.ErrNotFound) {
			return nil, false
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil, false
}

func (p *Pipeline) compareAndDelete(ctx context.Context, key, expected string) {
	if cur, err := p.redis.Get(ctx, key).Result(); err == nil && cur == expected {
		p.redis.Del(ctx, key)
	}
}

func (p *Pipeline) createSession(ctx context.Context, id uuid.UUID, event *models.TelemetryEvent) (*models.Session, error) {
	session := &models.Session{
		ID:            id,
		HoneypotID:    event.HoneypotID,
		AttackerIP:    event.AttackerIP,
		Protocol:      event.Protocol,
		Status:        models.SessionStatusActive,
		Username:      event.Username,
		Password:      event.Password,
		UserAgent:     event.UserAgent,
		ClientVersion: event.ClientVersion,
		ThreatScore:   computeInitialThreatScore(event),
		Tags:          []string{},
	}
	if err := p.sessionRepo.Create(ctx, session); err != nil {
		return nil, fmt.Errorf("creating session: %w", err)
	}

	go func(s models.Session) {
		gCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := p.honeypotRepo.IncrementSessions(gCtx, s.HoneypotID); err != nil {
			p.log.Warn("failed to increment honeypot session count", zap.Error(err))
		}
		if err := p.neo4j.MergeAttackerNode(gCtx, s.AttackerIP, s.ID.String()); err != nil {
			p.log.Warn("failed to merge attacker node in graph", zap.Error(err))
		}
		if geo, ok := p.geoip.Lookup(gCtx, s.AttackerIP); ok {
			if err := p.sessionRepo.UpdateGeo(gCtx, s.ID, geo.Country, geo.City, geo.ASN, geo.ASNOrg); err != nil {
				p.log.Warn("failed to store geoip data", zap.Error(err))
			}
			s.GeoCountry, s.GeoCity, s.ASN, s.ASNOrg = geo.Country, geo.City, geo.ASN, geo.ASNOrg
		}
		if err := p.publisher.PublishSession(gCtx, &s); err != nil {
			p.log.Warn("failed to publish new session event", zap.Error(err))
		}
	}(*session)

	return session, nil
}

// CloseSession closes a session and forgets its Redis mapping, so the next
// event from that attacker starts a fresh session.
func (p *Pipeline) CloseSession(ctx context.Context, id uuid.UUID) error {
	s, err := p.sessionRepo.GetByID(ctx, id)
	if err != nil {
		return err
	}
	if err := p.sessionRepo.Close(ctx, id); err != nil {
		return err
	}
	p.forgetSession(ctx, s)
	s.Status = models.SessionStatusClosed
	_ = p.publisher.PublishSession(ctx, s)
	return nil
}

func (p *Pipeline) forgetSession(ctx context.Context, s *models.Session) {
	key := sessionKey(s.HoneypotID, s.AttackerIP)
	if cur, err := p.redis.Get(ctx, key).Result(); err == nil && cur == s.ID.String() {
		p.redis.Del(ctx, key)
	}
}

// StartSessionReaper closes sessions that have been idle longer than SESSION_IDLE_TIMEOUT.
func (p *Pipeline) StartSessionReaper(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			closed, err := p.sessionRepo.CloseIdle(ctx, p.cfg.Telemetry.SessionIdleTimeout)
			if err != nil {
				p.log.Warn("session reaper failed", zap.Error(err))
				continue
			}
			for _, s := range closed {
				p.forgetSession(ctx, s)
				_ = p.publisher.PublishSession(ctx, s)
			}
			if len(closed) > 0 {
				p.log.Info("closed idle sessions", zap.Int("count", len(closed)))
			}
		}
	}
}

// honeypotKnown checks (with a short cache) that a honeypot ID is registered.
func (p *Pipeline) honeypotKnown(ctx context.Context, id uuid.UUID) bool {
	p.knownMu.Lock()
	if exp, ok := p.knownHoneypots[id]; ok && time.Now().Before(exp) {
		p.knownMu.Unlock()
		return true
	}
	p.knownMu.Unlock()

	exists, err := p.honeypotRepo.Exists(ctx, id)
	if err != nil || !exists {
		return false
	}
	p.knownMu.Lock()
	if len(p.knownHoneypots) > 10000 {
		p.knownHoneypots = map[uuid.UUID]time.Time{}
	}
	p.knownHoneypots[id] = time.Now().Add(time.Minute)
	p.knownMu.Unlock()
	return true
}

func (p *Pipeline) lockFor(id uuid.UUID) *sync.Mutex {
	h := fnv.New32a()
	h.Write(id[:])
	return &p.sessionLocks[h.Sum32()%uint32(len(p.sessionLocks))]
}

// IngestRawJSON parses and ingests a raw JSON event payload.
// Used by the HTTP telemetry ingest endpoint. Timestamps are accepted as RFC 3339,
// "YYYY-MM-DD HH:MM:SS[.ffffff]" (OpenCanary's utc_time) or Unix seconds.
func (p *Pipeline) IngestRawJSON(ctx context.Context, data []byte) error {
	var env struct {
		Source     string                 `json:"source"`
		HoneypotID string                 `json:"honeypot_id"`
		Timestamp  json.RawMessage        `json:"timestamp"`
		Data       map[string]interface{} `json:"data"`
		Raw        string                 `json:"raw"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return fmt.Errorf("unmarshaling raw event: %w", err)
	}
	if env.Data == nil {
		env.Data = map[string]interface{}{}
	}
	raw := models.RawIngestEvent{
		Source:     env.Source,
		HoneypotID: env.HoneypotID,
		Timestamp:  parseFlexibleTime(env.Timestamp),
		Data:       env.Data,
		Raw:        env.Raw,
	}
	if raw.Timestamp.IsZero() {
		raw.Timestamp = time.Now().UTC()
	}
	return p.Ingest(ctx, &raw)
}

func parseFlexibleTime(rawTS json.RawMessage) time.Time {
	if len(rawTS) == 0 || string(rawTS) == "null" {
		return time.Time{}
	}
	var num float64
	if err := json.Unmarshal(rawTS, &num); err == nil {
		sec := int64(num)
		return time.Unix(sec, int64((num-float64(sec))*1e9)).UTC()
	}
	var str string
	if err := json.Unmarshal(rawTS, &str); err != nil || str == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, str); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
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
