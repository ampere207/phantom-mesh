package handlers

import (
	"github.com/gofiber/fiber/v2"
	"go.uber.org/zap"

	apierrors "github.com/phantommesh/api/core/errors"
	"github.com/phantommesh/api/repositories"
)

// SessionHandler handles attacker session endpoints.
type SessionHandler struct {
	log         *zap.Logger
	sessionRepo *repositories.SessionRepository
	eventRepo   *repositories.EventRepository
}

func NewSessionHandler(
	log *zap.Logger,
	sessionRepo *repositories.SessionRepository,
	eventRepo *repositories.EventRepository,
) *SessionHandler {
	return &SessionHandler{
		log:         log,
		sessionRepo: sessionRepo,
		eventRepo:   eventRepo,
	}
}

// ListActive GET /api/v1/sessions
func (h *SessionHandler) ListActive(c *fiber.Ctx) error {
	sessions, err := h.sessionRepo.ListActive(c.Context())
	if err != nil {
		h.log.Error("listing active sessions", zap.Error(err))
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{
		"sessions": sessions,
		"total":    len(sessions),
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

	limit := c.QueryInt("limit", 100)
	if limit > 500 {
		limit = 500
	}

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

	if err := h.sessionRepo.Close(c.Context(), id); err != nil {
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{"message": "session closed", "id": id})
}
