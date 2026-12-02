package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v2"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/phantommesh/api/api"
	"github.com/phantommesh/api/api/handlers"
	"github.com/phantommesh/api/core/config"
	"github.com/phantommesh/api/orchestrator"
	"github.com/phantommesh/api/repositories"
	"github.com/phantommesh/api/telemetry"
	"github.com/phantommesh/api/utils"
	"github.com/redis/go-redis/v9"
)

func main() {
	// ── Logger ────────────────────────────────────────────────────────────────
	log := buildLogger()
	defer log.Sync()

	log.Info("PhantomMesh API starting up")

	// ── Configuration ─────────────────────────────────────────────────────────
	cfg, err := config.Load()
	if err != nil {
		log.Fatal("failed to load config", zap.Error(err))
	}

	// ── Root context with cancellation for clean shutdown ─────────────────────
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ── Database connections with retries ──────────────────────────────────────
	var pgPool *pgxpool.Pool
	log.Info("connecting to PostgreSQL...")
	for i := 0; i < 10; i++ {
		pgPool, err = repositories.NewPostgresPool(ctx, &cfg.Postgres)
		if err == nil {
			break
		}
		log.Warn("postgres connection failed, retrying...", zap.Int("attempt", i+1), zap.Error(err))
		time.Sleep(5 * time.Second)
	}
	if err != nil {
		log.Fatal("postgres connection failed after retries", zap.Error(err))
	}
	defer pgPool.Close()
	log.Info("PostgreSQL connected")

	var neo4jClient *repositories.Neo4jClient
	log.Info("connecting to Neo4j...")
	for i := 0; i < 10; i++ {
		neo4jClient, err = repositories.NewNeo4jClient(ctx, &cfg.Neo4j)
		if err == nil {
			break
		}
		log.Warn("neo4j connection failed, retrying...", zap.Int("attempt", i+1), zap.Error(err))
		time.Sleep(5 * time.Second)
	}
	if err != nil {
		log.Fatal("neo4j connection failed after retries", zap.Error(err))
	}
	defer neo4jClient.Close(ctx)
	log.Info("Neo4j connected")
	if err := neo4jClient.EnsureSchema(ctx); err != nil {
		// Usually means duplicate nodes already exist; the graph still works without constraints.
		log.Warn("could not create Neo4j constraints", zap.Error(err))
	}

	var redisClient *redis.Client
	log.Info("connecting to Redis...")
	for i := 0; i < 10; i++ {
		redisClient, err = repositories.NewRedisClient(ctx, &cfg.Redis)
		if err == nil {
			break
		}
		log.Warn("redis connection failed, retrying...", zap.Int("attempt", i+1), zap.Error(err))
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		log.Fatal("redis connection failed after retries", zap.Error(err))
	}
	defer redisClient.Close()
	log.Info("Redis connected")

	// ── Schema migrations ─────────────────────────────────────────────────────
	applied, err := repositories.Migrate(ctx, pgPool)
	if err != nil {
		log.Fatal("database migration failed", zap.Error(err))
	}
	log.Info("database schema up to date", zap.Int("migrations_applied", applied))

	// ── Repositories ──────────────────────────────────────────────────────────
	honeypotRepo := repositories.NewHoneypotRepository(pgPool)
	sessionRepo := repositories.NewSessionRepository(pgPool)
	eventRepo := repositories.NewEventRepository(pgPool)
	alertRepo := repositories.NewAlertRepository(pgPool)
	intelRepo := repositories.NewIntelRepository(pgPool)

	// ── Docker client ─────────────────────────────────────────────────────────
	log.Info("connecting to Docker daemon...", zap.String("docker_host", cfg.Docker.Host))
	dockerClient, err := utils.NewDockerClient()
	if err != nil {
		log.Fatal("docker client failed", zap.Error(err))
	}

	// Ensure the PhantomMesh Docker network exists.
	if err := dockerClient.EnsureNetwork(ctx, cfg.Docker.Network); err != nil {
		log.Warn("failed to ensure docker network", zap.Error(err))
	}
	log.Info("Docker daemon connected", zap.String("network", cfg.Docker.Network))

	// ── Orchestration layer ───────────────────────────────────────────────────
	registry := orchestrator.NewRegistry(cfg.Docker)
	orch := orchestrator.New(cfg, log, dockerClient, registry, honeypotRepo, neo4jClient)

	// Register the compose-managed sensors so their telemetry is accepted.
	orch.RegisterStatic(ctx, cfg.Static)

	// ── Telemetry pipeline ────────────────────────────────────────────────────
	pipeline := telemetry.NewPipeline(cfg, log, registry, eventRepo, sessionRepo, honeypotRepo,
		alertRepo, intelRepo, neo4jClient, redisClient, orch)
	if pipeline.GeminiEnabled() {
		log.Info("AI session summaries enabled", zap.String("model", cfg.Gemini.Model))
	} else {
		log.Info("GEMINI_API_KEY not set — using heuristic session summaries")
	}

	// Background workers.
	publisher := pipeline.Publisher()
	lifecycleMonitor := orchestrator.NewLifecycleMonitor(orch, honeypotRepo, log,
		func(ctx context.Context, id, status string) {
			_ = publisher.PublishStatusUpdate(ctx, id, status)
		})
	go lifecycleMonitor.Start(ctx)
	go pipeline.StartSessionReaper(ctx)
	go pipeline.Adaptive().StartDecoyJanitor(ctx)

	// ── WebSocket hub ─────────────────────────────────────────────────────────
	wsHandler := handlers.NewWSHandler(log, redisClient)
	go wsHandler.StartSubscriber(ctx)

	// ── Fiber HTTP server ─────────────────────────────────────────────────────
	app := fiber.New(fiber.Config{
		AppName:      "PhantomMesh API",
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		BodyLimit:    cfg.Server.BodyLimitBytes,
		ErrorHandler: fiberErrorHandler(log, cfg.IsProduction()),
	})

	// ── Handlers & routes ─────────────────────────────────────────────────────
	api.RegisterRoutes(app, cfg, log, api.Handlers{
		Auth:         handlers.NewAuthHandler(log, cfg.Auth),
		Honeypot:     handlers.NewHoneypotHandler(log, orch, registry, honeypotRepo, sessionRepo, publisher),
		Session:      handlers.NewSessionHandler(log, sessionRepo, eventRepo, pipeline),
		Telemetry:    handlers.NewTelemetryHandler(log, pipeline, eventRepo, redisClient),
		Topology:     handlers.NewTopologyHandler(log, honeypotRepo, sessionRepo),
		Alerts:       handlers.NewAlertHandler(log, alertRepo),
		Intelligence: handlers.NewIntelligenceHandler(log, intelRepo, sessionRepo, neo4jClient, pipeline.GeminiEnabled()),
		WS:           wsHandler,
	})

	if !cfg.IsProduction() {
		if cfg.Auth.AdminPassword == config.DevAdminPassword || cfg.Auth.IngestToken == config.DevIngestToken || cfg.Auth.JWTSecret == config.DevJWTSecret {
			log.Warn("running with development credentials — set ADMIN_PASSWORD, JWT_SECRET and INGEST_TOKEN before exposing PhantomMesh")
		}
	}

	// ── Start server ──────────────────────────────────────────────────────────
	addr := cfg.Server.Addr()
	log.Info("PhantomMesh API server starting", zap.String("addr", addr))

	// Run server in goroutine so we can handle shutdown signals.
	serverErr := make(chan error, 1)
	go func() {
		if err := app.Listen(addr); err != nil {
			serverErr <- err
		}
	}()

	// ── Graceful shutdown ─────────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)

	select {
	case sig := <-quit:
		log.Info("shutdown signal received", zap.String("signal", sig.String()))
	case err := <-serverErr:
		log.Error("server error", zap.Error(err))
	}

	cancel() // Signal all background goroutines to stop.

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer shutdownCancel()

	if err := app.ShutdownWithContext(shutdownCtx); err != nil {
		log.Error("graceful shutdown failed", zap.Error(err))
	}

	log.Info("PhantomMesh API stopped cleanly")
}

// buildLogger constructs a zap logger appropriate for the environment.
func buildLogger() *zap.Logger {
	env := os.Getenv("ENVIRONMENT")
	var cfg zap.Config

	if env == "production" {
		cfg = zap.NewProductionConfig()
	} else {
		cfg = zap.NewDevelopmentConfig()
		cfg.EncoderConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder
	}

	log, err := cfg.Build()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to build logger: %v\n", err)
		os.Exit(1)
	}
	return log
}

// fiberErrorHandler is the global error handler for unhandled panics/errors.
// In production, internal error details are logged but never returned to clients.
func fiberErrorHandler(log *zap.Logger, production bool) fiber.ErrorHandler {
	return func(c *fiber.Ctx, err error) error {
		code := fiber.StatusInternalServerError
		if e, ok := err.(*fiber.Error); ok {
			code = e.Code
		}
		message := err.Error()
		if code >= 500 {
			log.Error("unhandled fiber error",
				zap.String("path", c.Path()),
				zap.String("method", c.Method()),
				zap.Error(err),
			)
			if production {
				message = "an internal error occurred"
			}
		}
		return c.Status(code).JSON(fiber.Map{
			"error":   "INTERNAL_ERROR",
			"message": message,
			"ts":      time.Now().Unix(),
		})
	}
}
