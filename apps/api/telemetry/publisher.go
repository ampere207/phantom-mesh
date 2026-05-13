package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/repositories"
)

// BusMessage is the envelope published to Redis channels for WebSocket consumers.
type BusMessage struct {
	Type      string          `json:"type"`
	Timestamp time.Time       `json:"timestamp"`
	Payload   json.RawMessage `json:"payload"`
}

const (
	BusTypeEvent   = "telemetry_event"
	BusTypeSession = "session_update"
	BusTypeAlert   = "alert"
	BusTypeStatus  = "status_update"
)

// Publisher publishes normalized events to the Redis pub/sub event bus.
// WebSocket hub goroutines subscribe to these channels and push to connected browsers.
type Publisher struct {
	redis *redis.Client
	log   *zap.Logger
}

func NewPublisher(redisClient *redis.Client, log *zap.Logger) *Publisher {
	return &Publisher{redis: redisClient, log: log}
}

// PublishEvent serializes a TelemetryEvent and publishes it to the telemetry channel.
func (p *Publisher) PublishEvent(ctx context.Context, event *models.TelemetryEvent) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshaling event: %w", err)
	}

	msg := BusMessage{
		Type:      BusTypeEvent,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}

	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshaling bus message: %w", err)
	}

	if err := p.redis.Publish(ctx, repositories.KeyChannelTelemetry, data).Err(); err != nil {
		return fmt.Errorf("publishing to telemetry channel: %w", err)
	}

	// Also append to the stream for replay/history.
	p.redis.XAdd(ctx, &redis.XAddArgs{
		Stream: repositories.KeyStreamEvents,
		MaxLen: 10000,
		Values: map[string]interface{}{
			"data": string(data),
		},
	})

	return nil
}

// PublishSession publishes a new session start event to the sessions channel.
func (p *Publisher) PublishSession(ctx context.Context, session *models.Session) error {
	payload, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("marshaling session: %w", err)
	}

	msg := BusMessage{
		Type:      BusTypeSession,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}

	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshaling bus message: %w", err)
	}

	return p.redis.Publish(ctx, repositories.KeyChannelSessions, data).Err()
}

// PublishAlert publishes a threat alert to the alerts channel.
func (p *Publisher) PublishAlert(ctx context.Context, alert *models.Alert) error {
	payload, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("marshaling alert: %w", err)
	}

	msg := BusMessage{
		Type:      BusTypeAlert,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}

	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshaling bus message: %w", err)
	}

	return p.redis.Publish(ctx, repositories.KeyChannelAlerts, data).Err()
}

// PublishStatusUpdate publishes a honeypot status change event.
func (p *Publisher) PublishStatusUpdate(ctx context.Context, honeypotID, status string) error {
	type StatusPayload struct {
		HoneypotID string `json:"honeypot_id"`
		Status     string `json:"status"`
	}
	payload, _ := json.Marshal(StatusPayload{HoneypotID: honeypotID, Status: status})

	msg := BusMessage{
		Type:      BusTypeStatus,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}

	data, _ := json.Marshal(msg)
	return p.redis.Publish(ctx, repositories.KeyChannelTelemetry, data).Err()
}
