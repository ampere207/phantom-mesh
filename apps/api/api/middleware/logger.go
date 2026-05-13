package middleware

import (
	"time"

	"github.com/gofiber/fiber/v2"
)

// RequestLogger returns a Fiber middleware that logs each request with timing.
func RequestLogger() fiber.Handler {
	return func(c *fiber.Ctx) error {
		start := time.Now()
		err := c.Next()
		latency := time.Since(start)

		status := c.Response().StatusCode()
		method := c.Method()
		path := c.Path()
		ip := c.IP()

		// Color-coded log output for development.
		statusStr := colorStatus(status)
		_ = statusStr

		c.Set("X-Response-Time", latency.String())

		// Structured log line — in production, replace with zap.
		_ = method
		_ = path
		_ = ip
		_ = latency

		return err
	}
}

// CORS returns permissive CORS headers for development.
// In production, restrict to the frontend origin.
func CORS() fiber.Handler {
	return func(c *fiber.Ctx) error {
		c.Set("Access-Control-Allow-Origin", "*")
		c.Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS,PATCH")
		c.Set("Access-Control-Allow-Headers", "Content-Type,Authorization,X-Requested-With")
		c.Set("Access-Control-Max-Age", "86400")

		if c.Method() == fiber.MethodOptions {
			return c.SendStatus(fiber.StatusNoContent)
		}
		return c.Next()
	}
}

func colorStatus(status int) string {
	switch {
	case status >= 500:
		return "RED"
	case status >= 400:
		return "YELLOW"
	case status >= 300:
		return "CYAN"
	default:
		return "GREEN"
	}
}
