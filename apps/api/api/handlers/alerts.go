package handlers

import (
	"errors"

	"github.com/gofiber/fiber/v2"
	"go.uber.org/zap"

	apierrors "github.com/phantommesh/api/core/errors"
	"github.com/phantommesh/api/repositories"
)

// AlertHandler serves threat alerts.
type AlertHandler struct {
	log  *zap.Logger
	repo *repositories.AlertRepository
}

func NewAlertHandler(log *zap.Logger, repo *repositories.AlertRepository) *AlertHandler {
	return &AlertHandler{log: log, repo: repo}
}

// List GET /api/v1/alerts?status=open|resolved|all&limit=N
func (h *AlertHandler) List(c *fiber.Ctx) error {
	var resolved *bool
	switch c.Query("status", "all") {
	case "open":
		f := false
		resolved = &f
	case "resolved":
		t := true
		resolved = &t
	}
	limit := clamp(c.QueryInt("limit", 100), 1, 500)

	alerts, err := h.repo.List(c.Context(), resolved, limit)
	if err != nil {
		h.log.Error("listing alerts", zap.Error(err))
		return respondError(c, apierrors.Internal(err))
	}
	open, _ := h.repo.CountOpen(c.Context())
	return c.JSON(fiber.Map{"alerts": alerts, "total": len(alerts), "open": open})
}

// Resolve POST /api/v1/alerts/:id/resolve
func (h *AlertHandler) Resolve(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid alert ID"))
	}
	if err := h.repo.Resolve(c.Context(), id); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return respondError(c, apierrors.NotFound("alert"))
		}
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{"message": "alert resolved", "id": id})
}
