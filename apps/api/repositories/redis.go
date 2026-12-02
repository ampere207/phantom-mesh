package repositories

import (
	"context"
	"fmt"

	"github.com/phantommesh/api/core/config"
	"github.com/redis/go-redis/v9"
)

// NewRedisClient initializes and verifies a Redis connection.
func NewRedisClient(ctx context.Context, cfg *config.RedisConfig) (*redis.Client, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     cfg.Addr,
		Password: cfg.Password,
		DB:       cfg.DB,
	})

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("pinging redis: %w", err)
	}

	return client, nil
}

// Redis key namespaces.
const (
	KeyPrefixSession    = "pm:session:"
	KeyPrefixHoneypot   = "pm:honeypot:"
	KeyPrefixTelemetry  = "pm:telemetry:"
	KeyStreamEvents     = "pm:events:stream"
	KeyChannelTelemetry = "pm:telemetry:channel"
	KeyChannelAlerts    = "pm:alerts:channel"
	KeyChannelSessions  = "pm:sessions:channel"
)
