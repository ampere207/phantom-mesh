package custom

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/phantommesh/api/honeypots"
	"github.com/phantommesh/api/models"
)

// Adapter implements the honeypots.Adapter interface for custom deceptive web services.
// This covers fake admin panels, fake APIs, and fake login portals, all served by
// the single services/deceptive image with a different SERVICE_TYPE / APP_NAME.
type Adapter struct {
	hpType   models.HoneypotType
	image    string
	port     int
	protocol models.Protocol
	appNames []string
}

// NewFakeAdmin returns an adapter for the fake admin panel deceptive service.
func NewFakeAdmin(image string) *Adapter {
	return &Adapter{
		hpType:   models.HoneypotTypeFakeAdmin,
		image:    image,
		port:     9090,
		protocol: models.ProtocolHTTP,
		appNames: []string{
			"InternalOps Dashboard", "Corporate IT Admin", "Jenkins Console",
			"Grafana Internal", "HR Self-Service Portal", "Network Management Console",
		},
	}
}

// NewFakeAPI returns an adapter for the fake REST API deceptive service.
func NewFakeAPI(image string) *Adapter {
	return &Adapter{
		hpType:   models.HoneypotTypeCustomAPI,
		image:    image,
		port:     9090,
		protocol: models.ProtocolHTTP,
		appNames: []string{
			"Enterprise SaaS Portal", "Payments Gateway API", "Internal Billing API",
			"Customer Data Service", "Auth Gateway",
		},
	}
}

var serverBannerPool = []string{
	"nginx/1.18.0", "Apache/2.4.41 (Ubuntu)", "Microsoft-IIS/10.0", "nginx/1.24.0", "Kestrel",
}

func (a *Adapter) Type() models.HoneypotType { return a.hpType }
func (a *Adapter) ImageName() string         { return a.image }
func (a *Adapter) DefaultPort() int          { return a.port }
func (a *Adapter) Protocol() models.Protocol { return a.protocol }

// Resources: the deceptive service is a static Go binary in a scratch image,
// so it runs with no Linux capabilities at all.
func (a *Adapter) Resources() honeypots.ResourceLimits {
	return honeypots.ResourceLimits{MemoryMB: 128, CPUs: 0.1, PIDs: 64, DropAllCaps: true}
}

func (a *Adapter) ContainerEnv(hp *models.Honeypot) []string {
	return []string{
		fmt.Sprintf("APP_NAME=%s", honeypots.ConfigString(hp, "app_name", a.appNames[0])),
		fmt.Sprintf("SERVICE_TYPE=%s", honeypots.ConfigString(hp, "SERVICE_TYPE", string(a.hpType))),
		fmt.Sprintf("TELEMETRY_SOURCE=%s", string(a.hpType)),
		fmt.Sprintf("SERVER_BANNER=%s", honeypots.ConfigString(hp, "server_banner", serverBannerPool[0])),
		fmt.Sprintf("PORT=%d", a.port),
		"LOG_FORMAT=json",
		"TELEMETRY_ENABLED=true",
	}
}

func (a *Adapter) ContainerLabels(hp *models.Honeypot) map[string]string {
	return honeypots.StandardLabels(hp)
}

// RotateBanner presents a different product name and web server header.
func (a *Adapter) RotateBanner(hp *models.Honeypot, seed int) map[string]interface{} {
	return map[string]interface{}{
		"app_name":      honeypots.PickDifferent(a.appNames, honeypots.ConfigString(hp, "app_name", a.appNames[0]), seed),
		"server_banner": honeypots.PickDifferent(serverBannerPool, honeypots.ConfigString(hp, "server_banner", serverBannerPool[0]), seed+1),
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
		// Older builds of the deceptive service sent RemoteAddr ("ip:port").
		event.AttackerIP = honeypots.NormalizeIP(ip)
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
		event.AuthSuccess = honeypots.BoolPtr(false) // the fake portal always rejects
		event.Username, _ = raw.Data["username"].(string)
		event.Password, _ = raw.Data["password"].(string)
		event.HTTPMethod, _ = raw.Data["method"].(string)
		event.HTTPPath, _ = raw.Data["path"].(string)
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
	return honeypots.TCPHealthCheck(ctx, honeypots.HealthHost(hp), a.DefaultPort())
}

func (a *Adapter) Teardown(ctx context.Context, hp *models.Honeypot) error {
	return nil
}
