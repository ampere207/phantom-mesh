package cowrie

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/phantommesh/api/honeypots"
	"github.com/phantommesh/api/models"
)

// Adapter implements the honeypots.Adapter interface for Cowrie SSH/Telnet honeypots.
// Cowrie is a medium-interaction honeypot that emulates an SSH/Telnet server.
// The image is PhantomMesh's own Cowrie build (services/cowrie), which bundles the
// telemetry forwarder sidecar — the upstream cowrie/cowrie image does not.
type Adapter struct {
	image string
}

func New(image string) *Adapter {
	return &Adapter{image: image}
}

const (
	defaultHostname   = "ubuntu-server-01"
	defaultSSHVersion = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"
)

var hostnamePool = []string{
	"ubuntu-server-01", "web-prod-03", "db-replica-02", "ci-runner-07",
	"bastion-01", "k8s-node-04", "backup-srv-02", "jump-host-eu1",
}

var sshVersionPool = []string{
	"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4",
	"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
	"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3",
	"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
	"SSH-2.0-OpenSSH_7.4",
}

func (a *Adapter) Type() models.HoneypotType { return models.HoneypotTypeCowrie }
func (a *Adapter) ImageName() string         { return a.image }
func (a *Adapter) DefaultPort() int          { return 2222 }
func (a *Adapter) Protocol() models.Protocol { return models.ProtocolSSH }

func (a *Adapter) Resources() honeypots.ResourceLimits {
	return honeypots.ResourceLimits{MemoryMB: 512, CPUs: 0.5, PIDs: 256}
}

// ContainerEnv uses Cowrie's COWRIE_<SECTION>_<OPTION> environment overrides,
// which take precedence over values in cowrie.cfg.
func (a *Adapter) ContainerEnv(hp *models.Honeypot) []string {
	hostname := honeypots.ConfigString(hp, "hostname", defaultHostname)
	return []string{
		fmt.Sprintf("COWRIE_HOSTNAME=%s", hostname),
		fmt.Sprintf("COWRIE_HONEYPOT_HOSTNAME=%s", hostname),
		fmt.Sprintf("COWRIE_SHELL_HOSTNAME=%s", hostname),
		fmt.Sprintf("COWRIE_SSH_VERSION=%s", honeypots.ConfigString(hp, "ssh_version", defaultSSHVersion)),
	}
}

func (a *Adapter) ContainerLabels(hp *models.Honeypot) map[string]string {
	return honeypots.StandardLabels(hp)
}

// RotateBanner gives the SSH server a new hostname and version banner.
func (a *Adapter) RotateBanner(hp *models.Honeypot, seed int) map[string]interface{} {
	return map[string]interface{}{
		"hostname":    honeypots.PickDifferent(hostnamePool, honeypots.ConfigString(hp, "hostname", defaultHostname), seed),
		"ssh_version": honeypots.PickDifferent(sshVersionPool, honeypots.ConfigString(hp, "ssh_version", defaultSSHVersion), seed+1),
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

	if ip, ok := raw.Data["src_ip"].(string); ok {
		event.AttackerIP = honeypots.NormalizeIP(ip)
	}
	if proto, ok := raw.Data["protocol"].(string); ok && proto == "telnet" {
		event.Protocol = models.ProtocolTelnet
	}

	// Map Cowrie event IDs to our normalized EventType.
	cowrieEventID, _ := raw.Data["eventid"].(string)
	switch cowrieEventID {
	case "cowrie.session.connect":
		event.EventType = models.EventTypeConnection
		event.Severity = models.SeverityLow
		event.MITRETactic = "Reconnaissance"
		event.MITRETech = "T1046"

	case "cowrie.client.version":
		event.EventType = models.EventTypeConnection
		event.Severity = models.SeverityInfo
		event.ClientVersion, _ = raw.Data["version"].(string)

	case "cowrie.login.success":
		event.EventType = models.EventTypeAuthentication
		event.Severity = models.SeverityHigh
		event.AuthSuccess = honeypots.BoolPtr(true)
		event.Username, _ = raw.Data["username"].(string)
		event.Password, _ = raw.Data["password"].(string)
		event.MITRETactic = "Initial Access"
		event.MITRETech = "T1078"

	case "cowrie.login.failed":
		event.EventType = models.EventTypeAuthentication
		event.Severity = models.SeverityLow
		event.AuthSuccess = honeypots.BoolPtr(false)
		event.Username, _ = raw.Data["username"].(string)
		event.Password, _ = raw.Data["password"].(string)
		event.MITRETactic = "Credential Access"
		event.MITRETech = "T1110"

	case "cowrie.command.input", "cowrie.command.failed":
		event.EventType = models.EventTypeCommand
		event.Command, _ = raw.Data["input"].(string)
		cls := honeypots.ClassifyCommand(event.Command)
		event.Severity = cls.Severity
		event.MITRETactic = cls.Tactic
		event.MITRETech = cls.Technique

	case "cowrie.session.file_download", "cowrie.session.file_upload":
		event.EventType = models.EventTypeFileDownload
		// Malware staging on a compromised host is the most severe thing Cowrie can see.
		event.Severity = models.SeverityCritical
		event.FilePath, _ = raw.Data["url"].(string)
		if event.FilePath == "" {
			event.FilePath, _ = raw.Data["filename"].(string)
		}
		event.MITRETactic = "Command and Control"
		event.MITRETech = "T1105"

	case "cowrie.direct-tcpip.request":
		event.EventType = models.EventTypeCustom
		event.Severity = models.SeverityMedium
		event.MITRETactic = "Command and Control"
		event.MITRETech = "T1090"

	case "cowrie.session.closed":
		event.EventType = models.EventTypeDisconnection
		event.Severity = models.SeverityInfo

	default:
		event.EventType = models.EventTypeCustom
	}

	return event, nil
}

func (a *Adapter) HealthCheck(ctx context.Context, hp *models.Honeypot) error {
	return honeypots.TCPHealthCheck(ctx, honeypots.HealthHost(hp), a.DefaultPort())
}

func (a *Adapter) Teardown(ctx context.Context, hp *models.Honeypot) error {
	// Cowrie requires no special teardown beyond container removal.
	return nil
}
