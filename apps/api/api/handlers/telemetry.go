package handlers

import (
	"bufio"
	"fmt"
	"time"

	"github.com/gofiber/fiber/v2"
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
}

func NewTelemetryHandler(
	log *zap.Logger,
	pipeline *telemetry.Pipeline,
	eventRepo *repositories.EventRepository,
) *TelemetryHandler {
	return &TelemetryHandler{
		log:       log,
		pipeline:  pipeline,
		eventRepo: eventRepo,
	}
}

// Ingest POST /api/v1/telemetry/ingest
// Receives raw event payloads from honeypot adapters (or the honeypot containers themselves).
func (h *TelemetryHandler) Ingest(c *fiber.Ctx) error {
	if err := h.pipeline.IngestRawJSON(c.Context(), c.Body()); err != nil {
		h.log.Warn("telemetry ingest failed", zap.Error(err))
		return respondError(c, apierrors.BadRequest(err.Error()))
	}
	return c.JSON(fiber.Map{"status": "ingested"})
}

// ListRecent GET /api/v1/telemetry/events
func (h *TelemetryHandler) ListRecent(c *fiber.Ctx) error {
	limit := c.QueryInt("limit", 50)
	if limit > 200 {
		limit = 200
	}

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
// Server-Sent Events endpoint for clients that can't use WebSocket.
func (h *TelemetryHandler) Stream(c *fiber.Ctx) error {
	c.Set("Content-Type", "text/event-stream")
	c.Set("Cache-Control", "no-cache")
	c.Set("Connection", "keep-alive")
	c.Set("Transfer-Encoding", "chunked")

	c.Context().SetBodyStreamWriter(func(w *bufio.Writer) {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				// Send heartbeat to keep connection alive.
				fmt.Fprintf(w, "event: heartbeat\ndata: {\"ts\":%d}\n\n", time.Now().Unix())
				if err := w.Flush(); err != nil {
					return
				}
			}
		}
	})

	return nil
}
