package handlers

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"go.uber.org/zap"

	apierrors "github.com/phantommesh/api/core/errors"
	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/orchestrator"
	"github.com/phantommesh/api/repositories"
	"github.com/phantommesh/api/telemetry"
)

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

// publishStatus broadcasts a status change without touching the request context:
// Fiber recycles *fiber.Ctx once the handler returns, so goroutines must not use it.
func (h *HoneypotHandler) publishStatus(id uuid.UUID, status string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := h.publisher.PublishStatusUpdate(ctx, id.String(), status); err != nil {
			h.log.Warn("failed to publish status update", zap.Error(err))
		}
	}()
}

func (h *HoneypotHandler) ListTemplates(c *fiber.Ctx) error {
	templates := h.registry.Templates()
	return c.JSON(fiber.Map{
		"templates": templates,
		"total":     len(templates),
	})
}

func (h *HoneypotHandler) List(c *fiber.Ctx) error {
	honeypots, err := h.honeypotRepo.List(c.Context())
	if err != nil {
		h.log.Error("listing honeypots", zap.Error(err))
		return respondError(c, apierrors.Internal(err))
	}
	if honeypots == nil {
		honeypots = []*models.Honeypot{}
	}
	return c.JSON(fiber.Map{
		"honeypots": honeypots,
		"total":     len(honeypots),
	})
}

func (h *HoneypotHandler) Deploy(c *fiber.Ctx) error {
	var req models.DeploymentRequest
	if err := c.BodyParser(&req); err != nil {
		return respondError(c, apierrors.BadRequest("invalid request body"))
	}
	if req.Name == "" || req.Type == "" {
		return respondError(c, apierrors.BadRequest("name and type are required"))
	}

	hp, err := h.orchestrator.Deploy(c.Context(), &req)
	if err != nil {
		return h.orchestrationError(c, "deployment failed", err)
	}

	h.publishStatus(hp.ID, string(hp.Status))
	return c.Status(http.StatusCreated).JSON(hp)
}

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

func (h *HoneypotHandler) Stop(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	if err := h.orchestrator.Stop(c.Context(), id); err != nil {
		return h.orchestrationError(c, "stop failed", err)
	}

	h.publishStatus(id, string(models.HoneypotStatusStopped))
	return c.JSON(fiber.Map{"message": "honeypot stopped", "id": id})
}

func (h *HoneypotHandler) Restart(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	hp, err := h.orchestrator.Restart(c.Context(), id)
	if err != nil {
		return h.orchestrationError(c, "restart failed", err)
	}

	h.publishStatus(hp.ID, string(hp.Status))
	return c.JSON(hp)
}

// RotateBanner POST /api/v1/honeypots/:id/rotate — manual banner rotation.
func (h *HoneypotHandler) RotateBanner(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}
	changes, err := h.orchestrator.RotateBanner(c.Context(), id, int(time.Now().Unix()))
	if err != nil {
		return h.orchestrationError(c, "banner rotation failed", err)
	}
	h.publishStatus(id, string(models.HoneypotStatusActive))
	return c.JSON(fiber.Map{"message": "banner rotated", "id": id, "changes": changes})
}

func (h *HoneypotHandler) Delete(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	if err := h.orchestrator.Delete(c.Context(), id); err != nil {
		return h.orchestrationError(c, "delete failed", err)
	}
	h.publishStatus(id, "deleted")
	return c.SendStatus(http.StatusNoContent)
}

func (h *HoneypotHandler) GetStatus(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid honeypot ID"))
	}

	state, err := h.orchestrator.GetContainerStatus(c.Context(), id)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return respondError(c, apierrors.NotFound("honeypot"))
		}
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(state)
}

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

// orchestrationError maps orchestrator errors to HTTP responses.
func (h *HoneypotHandler) orchestrationError(c *fiber.Ctx, action string, err error) error {
	switch {
	case errors.Is(err, repositories.ErrNotFound):
		return respondError(c, apierrors.NotFound("honeypot"))
	case errors.Is(err, orchestrator.ErrInvalidRequest):
		return respondError(c, apierrors.BadRequest(err.Error()))
	case errors.Is(err, orchestrator.ErrPortInUse), errors.Is(err, orchestrator.ErrNoFreePort):
		return respondError(c, apierrors.New(http.StatusConflict, apierrors.ErrCodeConflict, err.Error(), err))
	case errors.Is(err, orchestrator.ErrStaticHoneypot):
		return respondError(c, apierrors.New(http.StatusConflict, apierrors.ErrCodeConflict,
			"this honeypot is managed by docker compose; stop or restart it instead", err))
	}
	h.log.Error(action, zap.Error(err))
	return respondError(c, apierrors.OrchestrationError(action+": "+err.Error(), err))
}

func parseUUID(c *fiber.Ctx, param string) (uuid.UUID, error) {
	return uuid.Parse(c.Params(param))
}

func respondError(c *fiber.Ctx, err *apierrors.APIError) error {
	return c.Status(err.Status).JSON(fiber.Map{
		"error":   err.Code,
		"message": err.Message,
	})
}
