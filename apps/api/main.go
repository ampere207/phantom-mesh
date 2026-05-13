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

	// ── Repositories ──────────────────────────────────────────────────────────
	honeypotRepo := repositories.NewHoneypotRepository(pgPool)
	sessionRepo := repositories.NewSessionRepository(pgPool)
	eventRepo := repositories.NewEventRepository(pgPool)

	// ── Docker client ─────────────────────────────────────────────────────────
	log.Info("connecting to Docker daemon...")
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
	registry := orchestrator.NewRegistry()
	orch := orchestrator.New(cfg, log, dockerClient, registry, honeypotRepo, neo4jClient)

	// Start lifecycle monitor in background.
	lifecycleMonitor := orchestrator.NewLifecycleMonitor(orch, honeypotRepo, log)
	go lifecycleMonitor.Start(ctx)

	// ── Telemetry pipeline ────────────────────────────────────────────────────
	pipeline := telemetry.NewPipeline(log, registry, eventRepo, sessionRepo, honeypotRepo, neo4jClient, redisClient, orch)

	// ── WebSocket hub ─────────────────────────────────────────────────────────
	wsHandler := handlers.NewWSHandler(log, redisClient)
	go wsHandler.StartSubscriber(ctx)

	// ── Fiber HTTP server ─────────────────────────────────────────────────────
	app := fiber.New(fiber.Config{
		AppName:      "PhantomMesh API",
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		ErrorHandler: fiberErrorHandler(log),
	})

	// ── Handlers ──────────────────────────────────────────────────────────────
	honeypotHandler := handlers.NewHoneypotHandler(
		log, orch, registry, honeypotRepo, sessionRepo, pipeline.Publisher(),
	)
	sessionHandler := handlers.NewSessionHandler(log, sessionRepo, eventRepo)
	telemetryHandler := handlers.NewTelemetryHandler(log, pipeline, eventRepo)
	topologyHandler := handlers.NewTopologyHandler(log, honeypotRepo, sessionRepo)

	// ── Routes ────────────────────────────────────────────────────────────────
	api.RegisterRoutes(app, honeypotHandler, sessionHandler, telemetryHandler, topologyHandler, wsHandler)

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
func fiberErrorHandler(log *zap.Logger) fiber.ErrorHandler {
	return func(c *fiber.Ctx, err error) error {
		log.Error("unhandled fiber error",
			zap.String("path", c.Path()),
			zap.String("method", c.Method()),
			zap.Error(err),
		)
		code := fiber.StatusInternalServerError
		if e, ok := err.(*fiber.Error); ok {
			code = e.Code
		}
		return c.Status(code).JSON(fiber.Map{
			"error":   "INTERNAL_ERROR",
			"message": err.Error(),
			"ts":      time.Now().Unix(),
		})
	}
}
