package handlers

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	apierrors "github.com/phantommesh/api/core/errors"
	"github.com/phantommesh/api/repositories"
	"github.com/phantommesh/api/telemetry"
)

// TelemetryHandler handles event ingestion and streaming endpoints.
type TelemetryHandler struct {
	log       *zap.Logger
	pipeline  *telemetry.Pipeline
	eventRepo *repositories.EventRepository
	redis     *redis.Client
}

func NewTelemetryHandler(
	log *zap.Logger,
	pipeline *telemetry.Pipeline,
	eventRepo *repositories.EventRepository,
	redisClient *redis.Client,
) *TelemetryHandler {
	return &TelemetryHandler{
		log:       log,
		pipeline:  pipeline,
		eventRepo: eventRepo,
		redis:     redisClient,
	}
}

// Ingest POST /api/v1/telemetry/ingest
// Receives raw event payloads from honeypot forwarders. Requires the ingest token.
func (h *TelemetryHandler) Ingest(c *fiber.Ctx) error {
	if err := h.pipeline.IngestRawJSON(c.Context(), c.Body()); err != nil {
		if errors.Is(err, telemetry.ErrUnknownHoneypot) {
			h.log.Warn("telemetry for unregistered honeypot rejected", zap.Error(err))
			return respondError(c, apierrors.NotFound("honeypot"))
		}
		h.log.Warn("telemetry ingest failed", zap.Error(err))
		return respondError(c, apierrors.BadRequest(err.Error()))
	}
	return c.JSON(fiber.Map{"status": "ingested"})
}

// ListRecent GET /api/v1/telemetry/events
func (h *TelemetryHandler) ListRecent(c *fiber.Ctx) error {
	limit := clamp(c.QueryInt("limit", 50), 1, 200)

	events, err := h.eventRepo.ListRecent(c.Context(), limit)
	if err != nil {
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{
		"events": events,
		"total":  len(events),
	})
}

// Stream GET /api/v1/telemetry/stream
// Server-Sent Events endpoint for clients that can't use WebSocket. It relays the
// same Redis pub/sub messages as /ws/live, plus a heartbeat every 15 seconds.
func (h *TelemetryHandler) Stream(c *fiber.Ctx) error {
	c.Set("Content-Type", "text/event-stream")
	c.Set("Cache-Control", "no-cache")
	c.Set("Connection", "keep-alive")
	c.Set("X-Accel-Buffering", "no")

	rdb := h.redis
	log := h.log

	c.Context().SetBodyStreamWriter(func(w *bufio.Writer) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		pubsub := rdb.Subscribe(ctx,
			repositories.KeyChannelTelemetry,
			repositories.KeyChannelSessions,
			repositories.KeyChannelAlerts,
		)
		defer pubsub.Close()
		msgs := pubsub.Channel()

		fmt.Fprintf(w, "event: connected\ndata: {\"ts\":%d}\n\n", time.Now().Unix())
		if err := w.Flush(); err != nil {
			return
		}

		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()

		for {
			select {
			case msg, ok := <-msgs:
				if !ok {
					return
				}
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg.Payload)
			case <-heartbeat.C:
				fmt.Fprintf(w, "event: heartbeat\ndata: {\"ts\":%d}\n\n", time.Now().Unix())
			}
			if err := w.Flush(); err != nil {
				log.Debug("SSE client disconnected")
				return
			}
		}
	})

	return nil
}
