package cowrie

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/phantommesh/api/models"
)

// Adapter implements the honeypots.Adapter interface for Cowrie SSH/Telnet honeypots.
// Cowrie is a medium-interaction honeypot that emulates an SSH/Telnet server.
type Adapter struct{}

func New() *Adapter {
	return &Adapter{}
}

func (a *Adapter) Type() models.HoneypotType {
	return models.HoneypotTypeCowrie
}

func (a *Adapter) ImageName() string {
	return "cowrie/cowrie:latest"
}

func (a *Adapter) DefaultPort() int {
	return 2222
}

func (a *Adapter) Protocol() models.Protocol {
	return models.ProtocolSSH
}

func (a *Adapter) ContainerEnv(hp *models.Honeypot) []string {
	hostname := "ubuntu-server"
	if h, ok := hp.Config["hostname"].(string); ok {
		hostname = h
	}
	return []string{
		fmt.Sprintf("COWRIE_HOSTNAME=%s", hostname),
		"COWRIE_LISTEN_ENDPOINTS=tcp:2222:interface=0.0.0.0",
	}
}

func (a *Adapter) ContainerLabels(hp *models.Honeypot) map[string]string {
	return map[string]string{
		"phantommesh.honeypot.id":   hp.ID.String(),
		"phantommesh.honeypot.type": string(hp.Type),
		"phantommesh.managed":       "true",
	}
}

// NormalizeEvent converts a raw Cowrie JSON event into the unified TelemetryEvent schema.
// Cowrie events include: login attempts, commands, file downloads, connections.
func (a *Adapter) NormalizeEvent(raw *models.RawIngestEvent) (*models.TelemetryEvent, error) {
	honeypotID, err := uuid.Parse(raw.HoneypotID)
	if err != nil {
		return nil, fmt.Errorf("invalid honeypot ID: %w", err)
	}

	event := &models.TelemetryEvent{
		ID:         uuid.New(),
		HoneypotID: honeypotID,
		Source:     "cowrie",
		Protocol:   models.ProtocolSSH,
		Severity:   models.SeverityInfo,
		Payload:    raw.Data,
		Timestamp:  raw.Timestamp,
		Raw:        raw.Raw,
	}

	// Extract attacker IP.
	if ip, ok := raw.Data["src_ip"].(string); ok {
		event.AttackerIP = ip
	}

	// Map Cowrie event IDs to our normalized EventType.
	cowrieEventID, _ := raw.Data["eventid"].(string)
	switch cowrieEventID {
	case "cowrie.session.connect":
		event.EventType = models.EventTypeConnection
		event.Severity = models.SeverityLow
		event.MITRETactic = "Reconnaissance"
		event.MITRETech = "T1046"

	case "cowrie.login.success":
		event.EventType = models.EventTypeAuthentication
		event.Severity = models.SeverityMedium
		event.Username, _ = raw.Data["username"].(string)
		event.Password, _ = raw.Data["password"].(string)
		event.MITRETactic = "Initial Access"
		event.MITRETech = "T1078"

	case "cowrie.login.failed":
		event.EventType = models.EventTypeAuthentication
		event.Severity = models.SeverityLow
		event.Username, _ = raw.Data["username"].(string)
		event.Password, _ = raw.Data["password"].(string)

	case "cowrie.command.input":
		event.EventType = models.EventTypeCommand
		event.Severity = models.SeverityMedium
		event.Command, _ = raw.Data["input"].(string)
		event.MITRETactic = "Execution"
		event.MITRETech = "T1059"

	case "cowrie.session.file_download":
		event.EventType = models.EventTypeFileDownload
		event.Severity = models.SeverityHigh
		event.FilePath, _ = raw.Data["url"].(string)
		event.MITRETactic = "Command and Control"
		event.MITRETech = "T1105"

	case "cowrie.session.closed":
		event.EventType = models.EventTypeDisconnection
		event.Severity = models.SeverityInfo

	default:
		event.EventType = models.EventTypeCustom
	}

	return event, nil
}

func (a *Adapter) HealthCheck(ctx context.Context, hp *models.Honeypot) error {
	// For Phase 1, health check is container-status based (done at orchestrator level).
	// Phase 2 will add TCP dial checks.
	return nil
}

func (a *Adapter) Teardown(ctx context.Context, hp *models.Honeypot) error {
	// Cowrie requires no special teardown beyond container removal.
	return nil
}

// BuildCowrieConfig generates a cowrie.cfg content string for dynamic configuration.
func BuildCowrieConfig(hp *models.Honeypot) string {
	hostname := "ubuntu-server"
	if h, ok := hp.Config["hostname"].(string); ok {
		hostname = h
	}

	motd := "Welcome to Ubuntu 22.04.3 LTS"
	if m, ok := hp.Config["motd"].(string); ok {
		motd = m
	}

	return fmt.Sprintf(`[honeypot]
hostname = %s
log_path = var/log/cowrie
download_path = ${honeypot:state_path}/downloads
share_path = share/cowrie
state_path = var/lib/cowrie
etc_path = etc
contents_path = honeyfs
txtcmds_path = txtcmds
ttylog = true
ttylog_path = ${honeypot:state_path}/tty
interact_enabled = false
timezone = UTC

[output_jsonlog]
enabled = true
logfile = ${honeypot:log_path}/cowrie.json

[output_stdout]
enabled = false

[ssh]
enabled = true
listen_endpoints = tcp:2222:interface=0.0.0.0
version = SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4

[telnet]
enabled = false

[shell]
hostname = %s
motd = %s

# Credential capture
[output_localsyslog]
enabled = false
`, hostname, hostname, motd) + fmt.Sprintf("\n# Generated for honeypot %s at %s\n", hp.ID, time.Now().UTC().Format(time.RFC3339))
}
