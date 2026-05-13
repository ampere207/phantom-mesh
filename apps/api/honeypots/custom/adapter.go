package custom

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/phantommesh/api/models"
)

// Adapter implements the honeypots.Adapter interface for custom deceptive web services.
// This covers fake admin panels, fake APIs, and fake login portals.
type Adapter struct {
	hpType   models.HoneypotType
	image    string
	port     int
	protocol models.Protocol
}

// NewFakeAdmin returns an adapter for the fake admin panel deceptive service.
func NewFakeAdmin() *Adapter {
	return &Adapter{
		hpType:   models.HoneypotTypeFakeAdmin,
		image:    "phantommeshcyberdeceptionplatform-fake-admin:latest",
		port:     9090,
		protocol: models.ProtocolHTTP,
	}
}

// NewFakeAPI returns an adapter for the fake REST API deceptive service.
func NewFakeAPI() *Adapter {
	return &Adapter{
		hpType:   models.HoneypotTypeCustomAPI,
		image:    "phantommeshcyberdeceptionplatform-fake-admin:latest",
		port:     9090,
		protocol: models.ProtocolHTTP,
	}
}

func (a *Adapter) Type() models.HoneypotType { return a.hpType }
func (a *Adapter) ImageName() string         { return a.image }
func (a *Adapter) DefaultPort() int          { return a.port }
func (a *Adapter) Protocol() models.Protocol { return a.protocol }

func (a *Adapter) ContainerEnv(hp *models.Honeypot) []string {
	appName := "InternalAdmin"
	if n, ok := hp.Config["app_name"].(string); ok {
		appName = n
	}
	
	sType := string(a.hpType)
	if s, ok := hp.Config["SERVICE_TYPE"].(string); ok {
		sType = s
	}

	return []string{
		fmt.Sprintf("APP_NAME=%s", appName),
		fmt.Sprintf("HONEYPOT_ID=%s", hp.ID.String()),
		fmt.Sprintf("SERVICE_TYPE=%s", sType),
		"PORT=9090",
		"LOG_FORMAT=json",
		"TELEMETRY_ENABLED=true",
	}
}

func (a *Adapter) ContainerLabels(hp *models.Honeypot) map[string]string {
	return map[string]string{
		"phantommesh.honeypot.id":   hp.ID.String(),
		"phantommesh.honeypot.type": string(hp.Type),
		"phantommesh.managed":       "true",
	}
}

// NormalizeEvent normalizes a raw custom deceptive service event.
// Custom services emit structured JSON logs with a "event_type" field.
func (a *Adapter) NormalizeEvent(raw *models.RawIngestEvent) (*models.TelemetryEvent, error) {
	honeypotID, err := uuid.Parse(raw.HoneypotID)
	if err != nil {
		return nil, fmt.Errorf("invalid honeypot ID: %w", err)
	}

	event := &models.TelemetryEvent{
		ID:         uuid.New(),
		HoneypotID: honeypotID,
		Source:     string(a.hpType),
		Protocol:   a.protocol,
		Severity:   models.SeverityMedium,
		Payload:    raw.Data,
		Timestamp:  raw.Timestamp,
		Raw:        raw.Raw,
	}

	if ip, ok := raw.Data["client_ip"].(string); ok {
		event.AttackerIP = ip
	}
	if ua, ok := raw.Data["user_agent"].(string); ok {
		event.UserAgent = ua
	}

	eventType, _ := raw.Data["event_type"].(string)
	switch eventType {
	case "http_request":
		event.EventType = models.EventTypeHTTPRequest
		event.Severity = models.SeverityLow
		event.HTTPMethod, _ = raw.Data["method"].(string)
		event.HTTPPath, _ = raw.Data["path"].(string)
		event.MITRETactic = "Reconnaissance"
		event.MITRETech = "T1592"

	case "login_attempt":
		event.EventType = models.EventTypeAuthentication
		event.Severity = models.SeverityHigh
		event.Username, _ = raw.Data["username"].(string)
		event.Password, _ = raw.Data["password"].(string)
		event.MITRETactic = "Credential Access"
		event.MITRETech = "T1110"

	case "api_probe":
		event.EventType = models.EventTypeHTTPRequest
		event.Severity = models.SeverityMedium
		event.HTTPMethod, _ = raw.Data["method"].(string)
		event.HTTPPath, _ = raw.Data["path"].(string)
		event.MITRETactic = "Discovery"
		event.MITRETech = "T1083"

	default:
		event.EventType = models.EventTypeCustom
	}

	return event, nil
}

func (a *Adapter) HealthCheck(ctx context.Context, hp *models.Honeypot) error {
	return nil
}

func (a *Adapter) Teardown(ctx context.Context, hp *models.Honeypot) error {
	return nil
}
