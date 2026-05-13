package opencanary

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/phantommesh/api/models"
)

// Adapter implements the honeypots.Adapter interface for OpenCanary multi-protocol honeypots.
// OpenCanary supports HTTP, FTP, SSH, SMB, RDP, and more.
type Adapter struct{}

func New() *Adapter {
	return &Adapter{}
}

func (a *Adapter) Type() models.HoneypotType {
	return models.HoneypotTypeOpenCanary
}

func (a *Adapter) ImageName() string {
	return "phantommeshcyberdeceptionplatform-opencanary:latest"
}

func (a *Adapter) DefaultPort() int {
	return 80
}

func (a *Adapter) Protocol() models.Protocol {
	return models.ProtocolHTTP
}

func (a *Adapter) ContainerEnv(hp *models.Honeypot) []string {
	return []string{
		"OPENCANARY_LOG_PATH=/var/log/opencanary",
	}
}

func (a *Adapter) ContainerLabels(hp *models.Honeypot) map[string]string {
	return map[string]string{
		"phantommesh.honeypot.id":   hp.ID.String(),
		"phantommesh.honeypot.type": string(hp.Type),
		"phantommesh.managed":       "true",
	}
}

// NormalizeEvent converts a raw OpenCanary JSON log line into the unified TelemetryEvent schema.
// OpenCanary events carry a dst_port and logtype to identify the service that triggered.
func (a *Adapter) NormalizeEvent(raw *models.RawIngestEvent) (*models.TelemetryEvent, error) {
	honeypotID, err := uuid.Parse(raw.HoneypotID)
	if err != nil {
		return nil, fmt.Errorf("invalid honeypot ID: %w", err)
	}

	event := &models.TelemetryEvent{
		ID:         uuid.New(),
		HoneypotID: honeypotID,
		Source:     "opencanary",
		Protocol:   models.ProtocolHTTP,
		Severity:   models.SeverityInfo,
		Payload:    raw.Data,
		Timestamp:  raw.Timestamp,
		Raw:        raw.Raw,
	}

	// Extract attacker IP.
	if srcHost, ok := raw.Data["src_host"].(string); ok {
		event.AttackerIP = srcHost
	}

	// Map logtype to normalized event.
	logType, _ := raw.Data["logtype"].(float64)
	switch int(logType) {
	case 3000: // HTTP page request
		event.EventType = models.EventTypeHTTPRequest
		event.Severity = models.SeverityLow
		event.Protocol = models.ProtocolHTTP
		if path, ok := raw.Data["path"].(string); ok {
			event.HTTPPath = path
		}
		if method, ok := raw.Data["method"].(string); ok {
			event.HTTPMethod = method
		}
		if ua, ok := raw.Data["useragent"].(string); ok {
			event.UserAgent = ua
		}
		event.MITRETactic = "Reconnaissance"
		event.MITRETech = "T1592"

	case 3001: // HTTP login
		event.EventType = models.EventTypeAuthentication
		event.Severity = models.SeverityMedium
		event.Protocol = models.ProtocolHTTP
		event.Username, _ = raw.Data["username"].(string)
		event.Password, _ = raw.Data["password"].(string)
		event.MITRETactic = "Credential Access"
		event.MITRETech = "T1110"

	case 1001: // SSH new connection
		event.EventType = models.EventTypeConnection
		event.Severity = models.SeverityLow
		event.Protocol = models.ProtocolSSH

	case 2000: // FTP login
		event.EventType = models.EventTypeAuthentication
		event.Severity = models.SeverityMedium
		event.Protocol = models.ProtocolFTP
		event.Username, _ = raw.Data["username"].(string)
		event.Password, _ = raw.Data["password"].(string)
		event.MITRETactic = "Credential Access"
		event.MITRETech = "T1110"

	case 4002: // Port scan detection
		event.EventType = models.EventTypePortScan
		event.Severity = models.SeverityHigh
		event.MITRETactic = "Reconnaissance"
		event.MITRETech = "T1046"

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

// DefaultConfig generates a baseline OpenCanary configuration JSON.
func DefaultConfig() string {
	return `{
  "device.node_id": "phantommesh-opencanary-001",
  "git.enabled": false,
  "ftp.enabled": true,
  "ftp.port": 21,
  "http.enabled": true,
  "http.port": 80,
  "http.banner": "Apache/2.4.41 (Ubuntu)",
  "httpproxy.enabled": false,
  "mysql.enabled": false,
  "nmap.enabled": false,
  "portscan.enabled": true,
  "portscan.ignore_localhost": true,
  "portscan.logfile": "/var/log/opencanary/portscan.log",
  "portscan.synrate": 5,
  "portscan.nmaposrate": 5,
  "portscan.lorate": 3,
  "rdp.enabled": false,
  "redis.enabled": false,
  "smb.enabled": false,
  "smtp.enabled": true,
  "smtp.port": 25,
  "snmp.enabled": false,
  "ssh.enabled": true,
  "ssh.port": 22,
  "ssh.version": "SSH-2.0-OpenSSH_8.9",
  "telnet.enabled": false,
  "tftp.enabled": false,
  "vnc.enabled": false,
  "logger": {
    "class": "PyLogger",
    "kwargs": {
      "formatters": {
        "plain": {"format": "%(message)s"}
      },
      "handlers": {
        "console": {
          "class": "logging.StreamHandler",
          "formatter": "plain"
        },
        "file": {
          "class": "logging.handlers.RotatingFileHandler",
          "filename": "/var/log/opencanary/opencanary.log",
          "formatter": "plain",
          "maxBytes": 10485760,
          "backupCount": 5
        }
      }
    }
  }
}`
}
