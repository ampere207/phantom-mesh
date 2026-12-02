package api

import (
	"time"

	fiberws "github.com/gofiber/contrib/websocket"
	"github.com/gofiber/fiber/v2"
	"go.uber.org/zap"

	"github.com/phantommesh/api/api/handlers"
	"github.com/phantommesh/api/api/middleware"
	"github.com/phantommesh/api/core/config"
)

// Handlers bundles every HTTP handler the router needs.
type Handlers struct {
	Auth         *handlers.AuthHandler
	Honeypot     *handlers.HoneypotHandler
	Session      *handlers.SessionHandler
	Telemetry    *handlers.TelemetryHandler
	Topology     *handlers.TopologyHandler
	Alerts       *handlers.AlertHandler
	Intelligence *handlers.IntelligenceHandler
	WS           *handlers.WSHandler
}

// RegisterRoutes configures all API routes on the Fiber app.
//
// Access model:
//   - /health                     public
//   - /api/v1/auth/login          public, rate limited
//   - /api/v1/telemetry/ingest    honeypots only (shared ingest token)
//   - everything else             operator JWT (Authorization: Bearer …;
//     the WebSocket and SSE endpoints also accept ?token=)
func RegisterRoutes(app *fiber.App, cfg *config.Config, log *zap.Logger, h Handlers) {
	secret := []byte(cfg.Auth.JWTSecret)

	// Global middleware.
	app.Use(middleware.RequestLogger(log))
	app.Use(middleware.SecurityHeaders())
	app.Use(middleware.CORS(cfg.Server.CORSOrigins))

	// Health check — no auth required.
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok", "service": "phantommesh-api"})
	})

	v1 := app.Group("/api/v1")

	// ── Authentication ────────────────────────────────────────────────────────
	loginLimiter := middleware.RateLimit(10, time.Minute)
	v1.Post("/auth/login", loginLimiter, h.Auth.Login)

	// ── Telemetry ingest (honeypot forwarders, shared-secret auth) ─────────────
	v1.Post("/telemetry/ingest", middleware.RequireIngestToken(cfg.Auth.IngestToken), h.Telemetry.Ingest)

	// ── SSE stream (token may be passed as a query parameter) ─────────────────
	v1.Get("/telemetry/stream", middleware.RequireAuth(secret, true), h.Telemetry.Stream)

	// ── Everything below requires an operator token ───────────────────────────
	// Group middleware matches by prefix, so it must be registered after the public
	// /api/v1 routes above (Fiber runs handlers in registration order).
	protected := v1.Group("", middleware.RequireAuth(secret, false))

	protected.Get("/auth/me", h.Auth.Me)

	// Deception templates.
	protected.Get("/templates", h.Honeypot.ListTemplates)

	// Honeypot orchestration.
	protected.Get("/honeypots", h.Honeypot.List)
	protected.Post("/honeypots", h.Honeypot.Deploy)
	protected.Get("/honeypots/:id", h.Honeypot.GetByID)
	protected.Post("/honeypots/:id/stop", h.Honeypot.Stop)
	protected.Post("/honeypots/:id/restart", h.Honeypot.Restart)
	protected.Post("/honeypots/:id/rotate", h.Honeypot.RotateBanner)
	protected.Delete("/honeypots/:id", h.Honeypot.Delete)
	protected.Get("/honeypots/:id/status", h.Honeypot.GetStatus)
	protected.Get("/honeypots/:id/sessions", h.Honeypot.GetSessions)

	// Attacker sessions.
	protected.Get("/sessions", h.Session.ListActive)
	protected.Get("/sessions/:id", h.Session.GetByID)
	protected.Get("/sessions/:id/events", h.Session.GetEvents)
	protected.Get("/sessions/:id/path", h.Intelligence.SessionPath)
	protected.Post("/sessions/:id/close", h.Session.Close)

	// Telemetry history.
	protected.Get("/telemetry/events", h.Telemetry.ListRecent)

	// Alerts.
	protected.Get("/alerts", h.Alerts.List)
	protected.Post("/alerts/:id/resolve", h.Alerts.Resolve)

	// Intelligence.
	protected.Get("/intelligence/summary", h.Intelligence.Summary)
	protected.Get("/intelligence/attackers/:ip", h.Intelligence.Attacker)
	protected.Get("/intelligence/export/stix", h.Intelligence.ExportSTIX)

	// Infrastructure topology.
	protected.Get("/topology", h.Topology.GetGraph)

	// ── WebSocket live feed ───────────────────────────────────────────────────
	app.Use("/ws", middleware.RequireAuth(secret, true), func(c *fiber.Ctx) error {
		if fiberws.IsWebSocketUpgrade(c) {
			return c.Next()
		}
		return fiber.ErrUpgradeRequired
	})
	app.Get("/ws/live", fiberws.New(h.WS.Handle))
}
