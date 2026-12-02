package middleware

import (
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"go.uber.org/zap"

	"github.com/phantommesh/api/core/auth"
)

// RequestLogger logs each request with status and latency. The query string is
// deliberately not logged, because WebSocket/SSE clients pass their token there.
func RequestLogger(log *zap.Logger) fiber.Handler {
	return func(c *fiber.Ctx) error {
		start := time.Now()
		err := c.Next()
		latency := time.Since(start)

		path := c.Path()
		if path == "/health" {
			return err
		}
		status := c.Response().StatusCode()
		fields := []zap.Field{
			zap.String("method", c.Method()),
			zap.String("path", path),
			zap.Int("status", status),
			zap.Duration("latency", latency),
			zap.String("ip", c.IP()),
		}
		switch {
		case status >= 500:
			log.Error("request", fields...)
		case status >= 400:
			log.Warn("request", fields...)
		default:
			log.Debug("request", fields...)
		}
		return err
	}
}

// CORS allows only the configured browser origins (the web console).
// Requests without an Origin header (curl, honeypot forwarders) are unaffected.
func CORS(allowed []string) fiber.Handler {
	allowAll := false
	set := map[string]bool{}
	for _, o := range allowed {
		if o == "*" {
			allowAll = true
		}
		set[strings.TrimRight(o, "/")] = true
	}
	return func(c *fiber.Ctx) error {
		origin := c.Get(fiber.HeaderOrigin)
		if origin != "" && (allowAll || set[origin]) {
			c.Set(fiber.HeaderAccessControlAllowOrigin, origin)
			c.Set(fiber.HeaderVary, "Origin")
			c.Set(fiber.HeaderAccessControlAllowMethods, "GET,POST,PUT,DELETE,OPTIONS,PATCH")
			c.Set(fiber.HeaderAccessControlAllowHeaders, "Content-Type,Authorization,X-Requested-With,X-PhantomMesh-Token")
			c.Set(fiber.HeaderAccessControlMaxAge, "86400")
		}
		if c.Method() == fiber.MethodOptions {
			return c.SendStatus(fiber.StatusNoContent)
		}
		return c.Next()
	}
}

// SecurityHeaders sets conservative response headers for an API.
func SecurityHeaders() fiber.Handler {
	return func(c *fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("Referrer-Policy", "no-referrer")
		c.Set("Cache-Control", "no-store")
		c.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		return c.Next()
	}
}

// RequireAuth accepts a valid operator JWT from the Authorization header.
// Browsers cannot set headers on WebSocket / EventSource connections, so those
// endpoints (allowQueryToken) may pass the token as ?token=.
func RequireAuth(secret []byte, allowQueryToken bool) fiber.Handler {
	return func(c *fiber.Ctx) error {
		token := bearer(c.Get(fiber.HeaderAuthorization))
		if token == "" && allowQueryToken {
			token = c.Query("token")
		}
		if token == "" {
			return unauthorized(c, "authentication required")
		}
		claims, err := auth.Verify(secret, token)
		if err != nil {
			if err == auth.ErrExpiredToken {
				return unauthorized(c, "session expired")
			}
			return unauthorized(c, "invalid token")
		}
		c.Locals("user", claims.Subject)
		return c.Next()
	}
}

// RequireIngestToken protects the telemetry endpoint: only honeypots holding the
// shared ingest secret can submit events.
func RequireIngestToken(expected string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		token := c.Get("X-PhantomMesh-Token")
		if token == "" {
			token = bearer(c.Get(fiber.HeaderAuthorization))
		}
		if token == "" || !auth.SecureCompare(token, expected) {
			return unauthorized(c, "invalid ingest token")
		}
		return c.Next()
	}
}

func bearer(h string) string {
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func unauthorized(c *fiber.Ctx, msg string) error {
	return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "UNAUTHORIZED", "message": msg})
}
