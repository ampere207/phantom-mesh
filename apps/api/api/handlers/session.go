package handlers

import (
	"errors"

	"github.com/gofiber/fiber/v2"
	"go.uber.org/zap"

	apierrors "github.com/phantommesh/api/core/errors"
	"github.com/phantommesh/api/repositories"
	"github.com/phantommesh/api/telemetry"
)

// SessionHandler handles attacker session endpoints.
type SessionHandler struct {
	log         *zap.Logger
	sessionRepo *repositories.SessionRepository
	eventRepo   *repositories.EventRepository
	pipeline    *telemetry.Pipeline
}

func NewSessionHandler(
	log *zap.Logger,
	sessionRepo *repositories.SessionRepository,
	eventRepo *repositories.EventRepository,
	pipeline *telemetry.Pipeline,
) *SessionHandler {
	return &SessionHandler{
		log:         log,
		sessionRepo: sessionRepo,
		eventRepo:   eventRepo,
		pipeline:    pipeline,
	}
}

// ListActive GET /api/v1/sessions — active sessions; ?status=all returns recent sessions of any status.
func (h *SessionHandler) ListActive(c *fiber.Ctx) error {
	var err error
	var sessions interface{}
	var total int
	if c.Query("status") == "all" {
		limit := clamp(c.QueryInt("limit", 100), 1, 500)
		list, e := h.sessionRepo.ListRecent(c.Context(), limit)
		sessions, total, err = list, len(list), e
	} else {
		list, e := h.sessionRepo.ListActive(c.Context())
		sessions, total, err = list, len(list), e
	}
	if err != nil {
		h.log.Error("listing sessions", zap.Error(err))
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{
		"sessions": sessions,
		"total":    total,
	})
}

// GetByID GET /api/v1/sessions/:id
func (h *SessionHandler) GetByID(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid session ID"))
	}

	session, err := h.sessionRepo.GetByID(c.Context(), id)
	if err != nil {
		return respondError(c, apierrors.NotFound("session"))
	}
	return c.JSON(session)
}

// GetEvents GET /api/v1/sessions/:id/events
func (h *SessionHandler) GetEvents(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid session ID"))
	}

	limit := clamp(c.QueryInt("limit", 100), 1, 500)
	events, err := h.eventRepo.ListBySession(c.Context(), id, limit)
	if err != nil {
		h.log.Error("fetching session events", zap.String("session_id", id.String()), zap.Error(err))
		return respondError(c, apierrors.Internal(err))
	}

	return c.JSON(fiber.Map{
		"events": events,
		"total":  len(events),
	})
}

// Close POST /api/v1/sessions/:id/close
func (h *SessionHandler) Close(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid session ID"))
	}

	if err := h.pipeline.CloseSession(c.Context(), id); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return respondError(c, apierrors.NotFound("session"))
		}
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{"message": "session closed", "id": id})
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
