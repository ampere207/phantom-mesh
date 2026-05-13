package handlers

import (
	"net/http"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"go.uber.org/zap"

	apierrors "github.com/phantommesh/api/core/errors"
	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/orchestrator"
	"github.com/phantommesh/api/repositories"
	"github.com/phantommesh/api/telemetry"
)

// HoneypotHandler handles all honeypot management endpoints.
type HoneypotHandler struct {
	log          *zap.Logger
	orchestrator *orchestrator.Orchestrator
	registry     *orchestrator.Registry
	honeypotRepo *repositories.HoneypotRepository
	sessionRepo  *repositories.SessionRepository
	publisher    *telemetry.Publisher
}

func NewHoneypotHandler(
	log *zap.Logger,
	orch *orchestrator.Orchestrator,
	registry *orchestrator.Registry,
	honeypotRepo *repositories.HoneypotRepository,
	sessionRepo *repositories.SessionRepository,
	publisher *telemetry.Publisher,
) *HoneypotHandler {
	return &HoneypotHandler{
		log:          log,
		orchestrator: orch,
		registry:     registry,
		honeypotRepo: honeypotRepo,
		sessionRepo:  sessionRepo,
		publisher:    publisher,
	}
}

// ListTemplates GET /api/v1/templates
func (h *HoneypotHandler) ListTemplates(c *fiber.Ctx) error {
	templates := h.registry.Templates()
	return c.JSON(fiber.Map{
		"templates": templates,
		"total":     len(templates),
	})
}

// List GET /api/v1/honeypots
func (h *HoneypotHandler) List(c *fiber.Ctx) error {
	honeypots, err := h.honeypotRepo.List(c.Context())
	if err != nil {
		h.log.Error("listing honeypots", zap.Error(err))
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{
		"honeypots": honeypots,
		"total":     len(honeypots),
	})
}

// Deploy POST /api/v1/honeypots
func (h *HoneypotHandler) Deploy(c *fiber.Ctx) error {
	var req models.DeploymentRequest
	if err := c.BodyParser(&req); err != nil {
		return respondError(c, apierrors.BadRequest("invalid request body"))
	}

	if req.Name == "" || req.Type == "" || req.Protocol == "" {
		return respondError(c, apierrors.BadRequest("name, type, and protocol are required"))
	}

	hp, err := h.orchestrator.Deploy(c.Context(), &req)
	if err != nil {
		h.log.Error("deploying honeypot", zap.Error(err))
		return respondError(c, apierrors.OrchestrationError("deployment failed", err))
	}

	// Publish status update to live clients.
	go func() {
		_ = h.publisher.PublishStatusUpdate(c.Context(), hp.ID.String(), string(hp.Status))
	}()

	return c.Status(http.StatusCreated).JSON(hp)
}

// GetByID GET /api/v1/honeypots/:id
func (h *HoneypotHandler) GetByID(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	hp, err := h.honeypotRepo.GetByID(c.Context(), id)
	if err != nil {
		return respondError(c, apierrors.NotFound("honeypot"))
	}
	return c.JSON(hp)
}

// Stop POST /api/v1/honeypots/:id/stop
func (h *HoneypotHandler) Stop(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	if err := h.orchestrator.Stop(c.Context(), id); err != nil {
		h.log.Error("stopping honeypot", zap.String("id", id.String()), zap.Error(err))
		return respondError(c, apierrors.OrchestrationError("stop failed", err))
	}

	go func() {
		_ = h.publisher.PublishStatusUpdate(c.Context(), id.String(), string(models.HoneypotStatusStopped))
	}()

	return c.JSON(fiber.Map{"message": "honeypot stopped", "id": id})
}

// Restart POST /api/v1/honeypots/:id/restart
func (h *HoneypotHandler) Restart(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	hp, err := h.orchestrator.Restart(c.Context(), id)
	if err != nil {
		h.log.Error("restarting honeypot", zap.String("id", id.String()), zap.Error(err))
		return respondError(c, apierrors.OrchestrationError("restart failed", err))
	}

	return c.JSON(hp)
}

// Delete DELETE /api/v1/honeypots/:id
func (h *HoneypotHandler) Delete(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	if err := h.orchestrator.Stop(c.Context(), id); err != nil {
		h.log.Warn("stop before delete failed", zap.Error(err))
	}

	if err := h.honeypotRepo.Delete(c.Context(), id); err != nil {
		return respondError(c, apierrors.Internal(err))
	}
	return c.SendStatus(http.StatusNoContent)
}

// GetStatus GET /api/v1/honeypots/:id/status
func (h *HoneypotHandler) GetStatus(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	state, err := h.orchestrator.GetContainerStatus(c.Context(), id)
	if err != nil {
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(state)
}

// GetSessions GET /api/v1/honeypots/:id/sessions
func (h *HoneypotHandler) GetSessions(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	sessions, err := h.sessionRepo.ListByHoneypot(c.Context(), id, 50)
	if err != nil {
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{"sessions": sessions, "total": len(sessions)})
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func parseUUID(c *fiber.Ctx, param string) (uuid.UUID, error) {
	return uuid.Parse(c.Params(param))
}

func respondError(c *fiber.Ctx, err *apierrors.APIError) error {
	return c.Status(err.Status).JSON(fiber.Map{
		"error":  err.Code,
		"message": err.Message,
	})
}
