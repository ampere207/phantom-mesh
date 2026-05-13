package api

import (
	"github.com/gofiber/fiber/v2"
	fiberws "github.com/gofiber/contrib/websocket"

	"github.com/phantommesh/api/api/handlers"
	"github.com/phantommesh/api/api/middleware"
)

// RegisterRoutes configures all API routes on the Fiber app.
// Routes are grouped by domain for clean separation.
func RegisterRoutes(
	app *fiber.App,
	honeypotHandler *handlers.HoneypotHandler,
	sessionHandler *handlers.SessionHandler,
	telemetryHandler *handlers.TelemetryHandler,
	topologyHandler *handlers.TopologyHandler,
	wsHandler *handlers.WSHandler,
) {
	// Global middleware.
	app.Use(middleware.RequestLogger())
	app.Use(middleware.CORS())

	// Health check — no auth required.
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok", "service": "phantommesh-api"})
	})

	// API v1 group.
	v1 := app.Group("/api/v1")

	// ── Deception Templates ───────────────────────────────────────────────────
	templates := v1.Group("/templates")
	templates.Get("/", honeypotHandler.ListTemplates)

	// ── Honeypot Orchestration ────────────────────────────────────────────────
	honeypots := v1.Group("/honeypots")
	honeypots.Get("/", honeypotHandler.List)
	honeypots.Post("/", honeypotHandler.Deploy)
	honeypots.Get("/:id", honeypotHandler.GetByID)
	honeypots.Post("/:id/stop", honeypotHandler.Stop)
	honeypots.Post("/:id/restart", honeypotHandler.Restart)
	honeypots.Delete("/:id", honeypotHandler.Delete)
	honeypots.Get("/:id/status", honeypotHandler.GetStatus)
	honeypots.Get("/:id/sessions", honeypotHandler.GetSessions)

	// ── Attacker Sessions ─────────────────────────────────────────────────────
	sessions := v1.Group("/sessions")
	sessions.Get("/", sessionHandler.ListActive)
	sessions.Get("/:id", sessionHandler.GetByID)
	sessions.Get("/:id/events", sessionHandler.GetEvents)
	sessions.Post("/:id/close", sessionHandler.Close)

	// ── Telemetry Ingest (called by honeypot adapters) ────────────────────────
	telemetry := v1.Group("/telemetry")
	telemetry.Post("/ingest", telemetryHandler.Ingest)
	telemetry.Get("/events", telemetryHandler.ListRecent)
	telemetry.Get("/stream", telemetryHandler.Stream) // SSE stream

	// ── Infrastructure Topology ───────────────────────────────────────────────
	topology := v1.Group("/topology")
	topology.Get("/", topologyHandler.GetGraph)

	// ── WebSocket Live Feed ───────────────────────────────────────────────────
	app.Use("/ws", func(c *fiber.Ctx) error {
		if fiberws.IsWebSocketUpgrade(c) {
			return c.Next()
		}
		return fiber.ErrUpgradeRequired
	})
	app.Get("/ws/live", fiberws.New(wsHandler.Handle))
}
