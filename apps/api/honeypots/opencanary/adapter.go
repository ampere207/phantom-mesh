package opencanary

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/phantommesh/api/honeypots"
	"github.com/phantommesh/api/models"
)

// Adapter implements the honeypots.Adapter interface for OpenCanary.
// OpenCanary is a multi-protocol, low-interaction canary (HTTP, FTP, SSH, SMTP,
// port-scan detection). The container renders its config from environment
// variables at start-up (services/opencanary/configure.py), which is what makes
// banner rotation possible.
type Adapter struct {
	image string
}

func New(image string) *Adapter {
	return &Adapter{image: image}
}

const (
	defaultHTTPBanner = "Apache/2.4.41 (Ubuntu)"
	defaultSSHVersion = "SSH-2.0-OpenSSH_8.9"
	defaultFTPBanner  = "FTP server ready"
)

var httpBannerPool = []string{
	"Apache/2.4.41 (Ubuntu)", "nginx/1.18.0 (Ubuntu)", "Microsoft-IIS/10.0",
	"Apache/2.4.57 (Debian)", "nginx/1.24.0", "lighttpd/1.4.59",
}

var sshVersionPool = []string{
	"SSH-2.0-OpenSSH_8.9", "SSH-2.0-OpenSSH_7.4", "SSH-2.0-OpenSSH_9.3",
	"SSH-2.0-dropbear_2020.81",
}

var ftpBannerPool = []string{
	"FTP server ready", "(vsFTPd 3.0.3)", "ProFTPD 1.3.6 Server ready.", "Pure-FTPd [privsep]",
}

func (a *Adapter) Type() models.HoneypotType { return models.HoneypotTypeOpenCanary }
func (a *Adapter) ImageName() string         { return a.image }
func (a *Adapter) DefaultPort() int          { return 80 }
func (a *Adapter) Protocol() models.Protocol { return models.ProtocolHTTP }

func (a *Adapter) Resources() honeypots.ResourceLimits {
	return honeypots.ResourceLimits{MemoryMB: 256, CPUs: 0.25, PIDs: 128}
}

func (a *Adapter) ContainerEnv(hp *models.Honeypot) []string {
	return []string{
		"OPENCANARY_LOG_PATH=/var/log/opencanary",
		fmt.Sprintf("OPENCANARY_NODE_ID=%s", hp.ContainerName),
		fmt.Sprintf("OPENCANARY_HTTP_BANNER=%s", honeypots.ConfigString(hp, "http_banner", defaultHTTPBanner)),
		fmt.Sprintf("OPENCANARY_SSH_VERSION=%s", honeypots.ConfigString(hp, "ssh_version", defaultSSHVersion)),
		fmt.Sprintf("OPENCANARY_FTP_BANNER=%s", honeypots.ConfigString(hp, "ftp_banner", defaultFTPBanner)),
	}
}

func (a *Adapter) ContainerLabels(hp *models.Honeypot) map[string]string {
	return honeypots.StandardLabels(hp)
}

// RotateBanner changes the HTTP server header, SSH version and FTP greeting.
func (a *Adapter) RotateBanner(hp *models.Honeypot, seed int) map[string]interface{} {
	return map[string]interface{}{
		"http_banner": honeypots.PickDifferent(httpBannerPool, honeypots.ConfigString(hp, "http_banner", defaultHTTPBanner), seed),
		"ssh_version": honeypots.PickDifferent(sshVersionPool, honeypots.ConfigString(hp, "ssh_version", defaultSSHVersion), seed+1),
		"ftp_banner":  honeypots.PickDifferent(ftpBannerPool, honeypots.ConfigString(hp, "ftp_banner", defaultFTPBanner), seed+2),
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

	if srcHost, ok := raw.Data["src_host"].(string); ok {
		event.AttackerIP = honeypots.NormalizeIP(srcHost)
	}

	// OpenCanary nests protocol details under "logdata".
	logdata, _ := raw.Data["logdata"].(map[string]interface{})
	field := func(key string) string {
		if logdata != nil {
			if v, ok := logdata[key].(string); ok {
				return v
			}
		}
		v, _ := raw.Data[key].(string)
		return v
	}

	// Log types follow opencanary/logger.py (LOG_HTTP_GET = 3000, LOG_SSH_LOGIN_ATTEMPT = 4002,
	// LOG_PORT_SYN = 5001, ...).
	logType, _ := raw.Data["logtype"].(float64)
	switch int(logType) {
	case 3000: // HTTP page request
		event.EventType = models.EventTypeHTTPRequest
		event.Severity = models.SeverityLow
		event.HTTPPath = field("PATH")
		if event.HTTPPath == "" {
			event.HTTPPath = field("path")
		}
		event.HTTPMethod = firstNonEmpty(field("method"), "GET")
		event.UserAgent = field("USERAGENT")
		if event.UserAgent == "" {
			event.UserAgent = field("useragent")
		}
		event.MITRETactic = "Reconnaissance"
		event.MITRETech = "T1592"

	case 3001: // HTTP login
		event.EventType = models.EventTypeAuthentication
		event.Severity = models.SeverityMedium
		event.AuthSuccess = honeypots.BoolPtr(false) // the canary never accepts a login
		event.Username = firstNonEmpty(field("USERNAME"), field("username"))
		event.Password = firstNonEmpty(field("PASSWORD"), field("password"))
		event.UserAgent = firstNonEmpty(field("USERAGENT"), field("useragent"))
		event.MITRETactic = "Credential Access"
		event.MITRETech = "T1110"

	case 4000, 4001, 4002: // SSH new connection / remote version / login attempt
		event.Protocol = models.ProtocolSSH
		if int(logType) == 4002 {
			event.EventType = models.EventTypeAuthentication
			event.Severity = models.SeverityMedium
			event.AuthSuccess = honeypots.BoolPtr(false)
			event.Username = firstNonEmpty(field("USERNAME"), field("username"))
			event.Password = firstNonEmpty(field("PASSWORD"), field("password"))
			event.MITRETactic = "Credential Access"
			event.MITRETech = "T1110"
		} else {
			event.EventType = models.EventTypeConnection
			event.Severity = models.SeverityLow
			event.ClientVersion = field("REMOTEVERSION")
			event.MITRETactic = "Reconnaissance"
			event.MITRETech = "T1046"
		}

	case 2000: // FTP login
		event.EventType = models.EventTypeAuthentication
		event.Severity = models.SeverityMedium
		event.Protocol = models.ProtocolFTP
		event.AuthSuccess = honeypots.BoolPtr(false)
		event.Username = firstNonEmpty(field("USERNAME"), field("username"))
		event.Password = firstNonEmpty(field("PASSWORD"), field("password"))
		event.MITRETactic = "Credential Access"
		event.MITRETech = "T1110"

	case 5001, 5002, 5003, 5004, 5005: // port scan family (SYN, OS, NMAP NULL/XMAS/FIN)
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
	return honeypots.TCPHealthCheck(ctx, honeypots.HealthHost(hp), a.DefaultPort())
}

func (a *Adapter) Teardown(ctx context.Context, hp *models.Honeypot) error {
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
