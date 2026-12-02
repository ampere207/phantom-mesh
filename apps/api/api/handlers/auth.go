package handlers

import (
	"github.com/gofiber/fiber/v2"
	"go.uber.org/zap"

	"github.com/phantommesh/api/core/auth"
	"github.com/phantommesh/api/core/config"
	apierrors "github.com/phantommesh/api/core/errors"
)

// AuthHandler issues operator tokens.
type AuthHandler struct {
	log *zap.Logger
	cfg config.AuthConfig
}

func NewAuthHandler(log *zap.Logger, cfg config.AuthConfig) *AuthHandler {
	return &AuthHandler{log: log, cfg: cfg}
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Login POST /api/v1/auth/login
func (h *AuthHandler) Login(c *fiber.Ctx) error {
	var req loginRequest
	if err := c.BodyParser(&req); err != nil {
		return respondError(c, apierrors.BadRequest("invalid request body"))
	}

	// Evaluate both comparisons every time so timing does not reveal which one failed.
	userOK := auth.SecureCompare(req.Username, h.cfg.AdminUsername)
	passOK := auth.SecureCompare(req.Password, h.cfg.AdminPassword)
	if !userOK || !passOK {
		h.log.Warn("operator login failed", zap.String("ip", c.IP()))
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error":   apierrors.ErrCodeUnauthorized,
			"message": "invalid username or password",
		})
	}

	token, exp, err := auth.Issue([]byte(h.cfg.JWTSecret), req.Username, "admin", h.cfg.TokenTTL)
	if err != nil {
		return respondError(c, apierrors.Internal(err))
	}
	h.log.Info("operator logged in", zap.String("user", req.Username), zap.String("ip", c.IP()))
	return c.JSON(fiber.Map{
		"token":      token,
		"expires_at": exp,
		"user":       req.Username,
	})
}

// Me GET /api/v1/auth/me
func (h *AuthHandler) Me(c *fiber.Ctx) error {
	return c.JSON(fiber.Map{"user": c.Locals("user"), "role": "admin"})
}
