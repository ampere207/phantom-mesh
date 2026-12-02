package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

// Insecure development defaults. The API refuses to start in production while
// any of these are still in use (see Validate).
const (
	DevJWTSecret     = "dev-secret-change-in-production"
	DevAdminPassword = "phantommesh"
	DevIngestToken   = "dev-ingest-token-change-me"
)

// Config holds all runtime configuration for the PhantomMesh API server.
type Config struct {
	Environment string
	Server      ServerConfig
	Auth        AuthConfig
	Postgres    PostgresConfig
	Neo4j       Neo4jConfig
	Redis       RedisConfig
	Docker      DockerConfig
	Gemini      GeminiConfig
	Telemetry   TelemetryConfig
	Adaptive    AdaptiveConfig
	Alerts      AlertConfig
	GeoIP       GeoIPConfig
	Static      []StaticHoneypot
}

type ServerConfig struct {
	Host            string
	Port            int
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	ShutdownTimeout time.Duration
	BodyLimitBytes  int
	CORSOrigins     []string
}

// AuthConfig controls operator authentication (JWT) and honeypot ingest authentication.
type AuthConfig struct {
	JWTSecret     string
	TokenTTL      time.Duration
	AdminUsername string
	AdminPassword string
	// IngestToken is the shared secret every honeypot must present when posting telemetry.
	IngestToken string
}

type PostgresConfig struct {
	Host     string
	Port     int
	User     string
	Password string
	Database string
	SSLMode  string
	MaxConns int32
	MinConns int32
}

type Neo4jConfig struct {
	URI      string
	Username string
	Password string
}

type RedisConfig struct {
	Addr     string
	Password string
	DB       int
}

type DockerConfig struct {
	Host        string
	Network     string
	LabelPrefix string
	// Images used for honeypots the API deploys at runtime.
	CowrieImage     string
	OpenCanaryImage string
	DeceptiveImage  string
	// Port range used when the API has to pick a host port itself.
	PortRangeStart int
	PortRangeEnd   int
}

type GeminiConfig struct {
	APIKey  string
	Model   string
	Timeout time.Duration
	// MinInterval throttles summaries to at most one per session per interval.
	MinInterval time.Duration
}

type TelemetryConfig struct {
	// CallbackURL is the API address honeypot containers post telemetry to.
	CallbackURL string
	// SessionTTL is how long an idle attacker session stays open.
	SessionIdleTimeout time.Duration
	// ScanWindow / ScanThreshold drive cross-honeypot port-scan correlation.
	ScanWindow    time.Duration
	ScanThreshold int
}

type AdaptiveConfig struct {
	Enabled          bool
	DecoyCooldown    time.Duration
	MaxActiveDecoys  int
	DecoyTTL         time.Duration
	RotationCooldown time.Duration
}

type AlertConfig struct {
	WebhookURL  string
	MinSeverity string
	DedupWindow time.Duration
}

type GeoIPConfig struct {
	Enabled  bool
	Endpoint string
}

// StaticHoneypot describes a honeypot started by docker compose rather than by the API.
// The API registers it at startup so its telemetry is accepted.
type StaticHoneypot struct {
	ID            string
	Name          string
	Type          string
	Protocol      string
	ContainerName string
	ExternalPort  int
	InternalPort  int
	Description   string
}

// Load reads configuration from environment variables, optionally loading a .env file.
func Load() (*Config, error) {
	// Best-effort .env load — does not fail if file is absent.
	_ = godotenv.Load()

	cfg := &Config{
		Environment: getEnv("ENVIRONMENT", "development"),
		Server: ServerConfig{
			Host:            getEnv("SERVER_HOST", "0.0.0.0"),
			Port:            getEnvInt("SERVER_PORT", 8080),
			ReadTimeout:     getEnvDuration("SERVER_READ_TIMEOUT", 30*time.Second),
			WriteTimeout:    getEnvDuration("SERVER_WRITE_TIMEOUT", 30*time.Second),
			ShutdownTimeout: getEnvDuration("SERVER_SHUTDOWN_TIMEOUT", 10*time.Second),
			BodyLimitBytes:  getEnvInt("SERVER_BODY_LIMIT_BYTES", 1<<20),
			CORSOrigins:     getEnvList("CORS_ORIGINS", []string{"http://localhost:3000", "http://127.0.0.1:3000"}),
		},
		Auth: AuthConfig{
			JWTSecret:     getEnvNonEmpty("JWT_SECRET", DevJWTSecret),
			TokenTTL:      getEnvDuration("JWT_TTL", 12*time.Hour),
			AdminUsername: getEnvNonEmpty("ADMIN_USERNAME", "admin"),
			AdminPassword: getEnvNonEmpty("ADMIN_PASSWORD", DevAdminPassword),
			IngestToken:   getEnvNonEmpty("INGEST_TOKEN", DevIngestToken),
		},
		Postgres: PostgresConfig{
			Host:     getEnv("POSTGRES_HOST", "localhost"),
			Port:     getEnvInt("POSTGRES_PORT", 5432),
			User:     getEnv("POSTGRES_USER", "phantommesh"),
			Password: getEnv("POSTGRES_PASSWORD", "phantommesh"),
			Database: getEnv("POSTGRES_DB", "phantommesh"),
			SSLMode:  getEnv("POSTGRES_SSLMODE", "disable"),
			MaxConns: int32(getEnvInt("POSTGRES_MAX_CONNS", 20)),
			MinConns: int32(getEnvInt("POSTGRES_MIN_CONNS", 2)),
		},
		Neo4j: Neo4jConfig{
			URI:      getEnv("NEO4J_URI", "bolt://localhost:7687"),
			Username: getEnv("NEO4J_USER", "neo4j"),
			Password: getEnv("NEO4J_PASSWORD", "phantommesh"),
		},
		Redis: RedisConfig{
			Addr: getEnv("REDIS_ADDR", "localhost:6379"),
			// Matches the compose default; set REDIS_PASSWORD="" for a Redis without auth.
			Password: getEnv("REDIS_PASSWORD", "phantommesh"),
			DB:       getEnvInt("REDIS_DB", 0),
		},
		Docker: DockerConfig{
			Host:            getEnv("DOCKER_HOST", "unix:///var/run/docker.sock"),
			Network:         getEnv("DOCKER_NETWORK", "phantommesh_deception"),
			LabelPrefix:     getEnv("DOCKER_LABEL_PREFIX", "phantommesh"),
			CowrieImage:     getEnv("COWRIE_IMAGE", "phantommesh/cowrie:latest"),
			OpenCanaryImage: getEnv("OPENCANARY_IMAGE", "phantommesh/opencanary:latest"),
			DeceptiveImage:  getEnv("DECEPTIVE_IMAGE", "phantommesh/deceptive:latest"),
			PortRangeStart:  getEnvInt("DECOY_PORT_RANGE_START", 20000),
			PortRangeEnd:    getEnvInt("DECOY_PORT_RANGE_END", 20999),
		},
		Gemini: GeminiConfig{
			APIKey:      getEnv("GEMINI_API_KEY", ""),
			Model:       getEnvNonEmpty("GEMINI_MODEL", "gemini-2.5-flash"),
			Timeout:     getEnvDuration("GEMINI_TIMEOUT", 20*time.Second),
			MinInterval: getEnvDuration("GEMINI_MIN_INTERVAL", 60*time.Second),
		},
		Telemetry: TelemetryConfig{
			CallbackURL:        getEnvNonEmpty("TELEMETRY_CALLBACK_URL", "http://api:8080"),
			SessionIdleTimeout: getEnvDuration("SESSION_IDLE_TIMEOUT", 30*time.Minute),
			ScanWindow:         getEnvDuration("SCAN_CORRELATION_WINDOW", 60*time.Second),
			ScanThreshold:      getEnvInt("SCAN_CORRELATION_THRESHOLD", 3),
		},
		Adaptive: AdaptiveConfig{
			Enabled:          getEnvBool("ADAPTIVE_ENABLED", true),
			DecoyCooldown:    getEnvDuration("ADAPTIVE_DECOY_COOLDOWN", 15*time.Minute),
			MaxActiveDecoys:  getEnvInt("ADAPTIVE_MAX_DECOYS", 6),
			DecoyTTL:         getEnvDuration("ADAPTIVE_DECOY_TTL", 2*time.Hour),
			RotationCooldown: getEnvDuration("ADAPTIVE_ROTATION_COOLDOWN", 10*time.Minute),
		},
		Alerts: AlertConfig{
			WebhookURL:  getEnv("ALERT_WEBHOOK_URL", ""),
			MinSeverity: getEnvNonEmpty("ALERT_WEBHOOK_MIN_SEVERITY", "high"),
			DedupWindow: getEnvDuration("ALERT_DEDUP_WINDOW", 15*time.Minute),
		},
		GeoIP: GeoIPConfig{
			Enabled:  getEnvBool("GEOIP_ENABLED", false),
			Endpoint: getEnvNonEmpty("GEOIP_ENDPOINT", "http://ip-api.com/json/"),
		},
	}

	cfg.Static = loadStaticHoneypots()

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// IsProduction reports whether the API runs in production mode.
func (c *Config) IsProduction() bool {
	return strings.EqualFold(c.Environment, "production")
}

// Validate rejects configurations that are unsafe to run in production.
func (c *Config) Validate() error {
	if c.Docker.PortRangeStart < 1024 || c.Docker.PortRangeEnd > 65535 || c.Docker.PortRangeStart > c.Docker.PortRangeEnd {
		return fmt.Errorf("invalid decoy port range %d-%d", c.Docker.PortRangeStart, c.Docker.PortRangeEnd)
	}
	if !c.IsProduction() {
		return nil
	}
	var problems []string
	if c.Auth.JWTSecret == DevJWTSecret || c.Auth.JWTSecret == "change-this-in-production" || len(c.Auth.JWTSecret) < 32 {
		problems = append(problems, "JWT_SECRET must be set to a random value of at least 32 characters")
	}
	if c.Auth.AdminPassword == DevAdminPassword || len(c.Auth.AdminPassword) < 12 {
		problems = append(problems, "ADMIN_PASSWORD must be set to at least 12 characters")
	}
	if c.Auth.IngestToken == DevIngestToken || len(c.Auth.IngestToken) < 24 {
		problems = append(problems, "INGEST_TOKEN must be set to a random value of at least 24 characters")
	}
	if len(problems) > 0 {
		return fmt.Errorf("unsafe production configuration: %s", strings.Join(problems, "; "))
	}
	return nil
}

// loadStaticHoneypots returns the compose-managed sensors to register at startup.
func loadStaticHoneypots() []StaticHoneypot {
	candidates := []struct {
		envID     string
		defaultID string
		hp        StaticHoneypot
	}{
		{"COWRIE_HONEYPOT_ID", "497f6eca-6276-4993-bfeb-53cbbbba6f08", StaticHoneypot{
			Name: "Cowrie SSH (core)", Type: "cowrie", Protocol: "ssh",
			ContainerName: getEnv("COWRIE_CONTAINER", "phantommesh-cowrie"),
			ExternalPort:  getEnvInt("COWRIE_EXTERNAL_PORT", 2222), InternalPort: 2222,
			Description: "Compose-managed Cowrie SSH honeypot",
		}},
		{"OPENCANARY_HONEYPOT_ID", "6a2f41a3-c54c-4b8e-9d2d-1f1b2c3d4e51", StaticHoneypot{
			Name: "OpenCanary (core)", Type: "opencanary", Protocol: "http",
			ContainerName: getEnv("OPENCANARY_CONTAINER", "phantommesh-opencanary"),
			ExternalPort:  getEnvInt("OPENCANARY_EXTERNAL_PORT", 8181), InternalPort: 80,
			Description: "Compose-managed OpenCanary multi-protocol canary",
		}},
		{"FAKE_ADMIN_HONEYPOT_ID", "8c9d7e6f-5a4b-4c3d-8e2f-1a0b9c8d7e62", StaticHoneypot{
			Name: "Fake Admin Panel (core)", Type: "fake_admin", Protocol: "http",
			ContainerName: getEnv("FAKE_ADMIN_CONTAINER", "phantommesh-fake-admin"),
			ExternalPort:  getEnvInt("FAKE_ADMIN_EXTERNAL_PORT", 9090), InternalPort: 9090,
			Description: "Compose-managed deceptive admin portal",
		}},
	}

	var out []StaticHoneypot
	for _, c := range candidates {
		// Defaults match docker-compose.yml; set the variable to "none" to skip a sensor.
		id := getEnvNonEmpty(c.envID, c.defaultID)
		if strings.EqualFold(id, "none") {
			continue
		}
		hp := c.hp
		hp.ID = id
		out = append(out, hp)
	}
	return out
}

// DSN returns a PostgreSQL connection string.
func (p *PostgresConfig) DSN() string {
	return fmt.Sprintf(
		"host=%s port=%d user=%s password=%s dbname=%s sslmode=%s pool_max_conns=%d pool_min_conns=%d",
		p.Host, p.Port, p.User, p.Password, p.Database, p.SSLMode, p.MaxConns, p.MinConns,
	)
}

// Addr returns the full server listen address.
func (s *ServerConfig) Addr() string {
	return fmt.Sprintf("%s:%d", s.Host, s.Port)
}

func getEnv(key, defaultVal string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return defaultVal
}

// getEnvNonEmpty treats an empty variable the same as an unset one.
func getEnvNonEmpty(key, defaultVal string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return defaultVal
}

func getEnvInt(key string, defaultVal int) int {
	if v, ok := os.LookupEnv(key); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return defaultVal
}

func getEnvBool(key string, defaultVal bool) bool {
	if v, ok := os.LookupEnv(key); ok {
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return b
		}
	}
	return defaultVal
}

func getEnvDuration(key string, defaultVal time.Duration) time.Duration {
	if v, ok := os.LookupEnv(key); ok {
		if d, err := time.ParseDuration(strings.TrimSpace(v)); err == nil {
			return d
		}
	}
	return defaultVal
}

func getEnvList(key string, defaultVal []string) []string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return defaultVal
	}
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
