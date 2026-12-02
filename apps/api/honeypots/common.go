package honeypots

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/phantommesh/api/models"
)

// ResourceLimits caps what one honeypot container may consume.
type ResourceLimits struct {
	MemoryMB int64
	CPUs     float64
	PIDs     int64
	// DropAllCaps removes every Linux capability (safe only for images that need none).
	DropAllCaps bool
}

// StandardLabels are the Docker labels every PhantomMesh-managed container carries.
func StandardLabels(hp *models.Honeypot) map[string]string {
	return map[string]string{
		"phantommesh.honeypot.id":   hp.ID.String(),
		"phantommesh.honeypot.type": string(hp.Type),
		"phantommesh.managed":       "true",
	}
}

// NormalizeIP strips a port (and IPv6 brackets) from an address and validates it.
// "1.2.3.4:5555" → "1.2.3.4"; "[::1]:80" → "::1". Invalid input returns "".
func NormalizeIP(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	addr = strings.Trim(addr, "[]")
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return ""
}

// TCPHealthCheck dials host:port to confirm a service is accepting connections.
func TCPHealthCheck(ctx context.Context, host string, port int) error {
	if host == "" {
		return fmt.Errorf("no container host to check")
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	return conn.Close()
}

// HealthHost is the DNS name the API uses to reach a honeypot over the deception network.
func HealthHost(hp *models.Honeypot) string {
	return hp.ContainerName
}

// ConfigString reads a string from a honeypot's config map.
func ConfigString(hp *models.Honeypot, key, def string) string {
	if hp.Config != nil {
		if v, ok := hp.Config[key].(string); ok && v != "" {
			return v
		}
	}
	return def
}

// PickDifferent returns the first option that differs from current, starting at a
// position derived from seed so successive rotations walk through the pool.
func PickDifferent(options []string, current string, seed int) string {
	if len(options) == 0 {
		return current
	}
	if seed < 0 {
		seed = -seed
	}
	for i := 0; i < len(options); i++ {
		cand := options[(seed+i)%len(options)]
		if cand != current {
			return cand
		}
	}
	return options[0]
}

// CommandClassification is the threat assessment of one shell command.
type CommandClassification struct {
	Severity  models.Severity
	Tactic    string
	Technique string
}

type commandRule struct {
	re  *regexp.Regexp
	cls CommandClassification
}

// Rules are evaluated in order; the first match wins.
var commandRules = []commandRule{
	// Download-and-execute: classic dropper behavior.
	{regexp.MustCompile(`(?i)(curl|wget)[^|;&]*\|\s*(ba|z|da)?sh|(curl|wget|tftp|ftpget)\b.*(&&|;)\s*(chmod\s+\+?[0-7]*x|\./|sh\s|bash\s)`),
		CommandClassification{models.SeverityCritical, "Execution", "T1059.004"}},
	// Destructive / anti-forensics.
	{regexp.MustCompile(`(?i)\brm\s+-rf\s+/(\s|$)|\bmkfs\b|\bdd\s+if=.*of=/dev/|history\s+-c|unset\s+HISTFILE|shred\s`),
		CommandClassification{models.SeverityCritical, "Defense Evasion", "T1070"}},
	// Persistence.
	{regexp.MustCompile(`(?i)authorized_keys`),
		CommandClassification{models.SeverityHigh, "Persistence", "T1098.004"}},
	{regexp.MustCompile(`(?i)\bcrontab\b|/etc/cron`),
		CommandClassification{models.SeverityHigh, "Persistence", "T1053.003"}},
	{regexp.MustCompile(`(?i)\b(useradd|adduser|usermod)\b|passwd\s+\w+`),
		CommandClassification{models.SeverityHigh, "Persistence", "T1136.001"}},
	{regexp.MustCompile(`(?i)systemctl\s+(enable|start)|/etc/rc\.local|/etc/init\.d/`),
		CommandClassification{models.SeverityHigh, "Persistence", "T1543.002"}},
	// Credential access.
	{regexp.MustCompile(`(?i)/etc/shadow|/etc/passwd|\.ssh/id_|\.bash_history|\.aws/credentials`),
		CommandClassification{models.SeverityHigh, "Credential Access", "T1003.008"}},
	// Tool transfer.
	{regexp.MustCompile(`(?i)\b(wget|curl|tftp|ftpget|scp)\b`),
		CommandClassification{models.SeverityHigh, "Command and Control", "T1105"}},
	// Crypto-mining indicators.
	{regexp.MustCompile(`(?i)xmrig|minerd|stratum\+tcp|cryptonight`),
		CommandClassification{models.SeverityCritical, "Impact", "T1496"}},
	// Discovery.
	{regexp.MustCompile(`(?i)^\s*(uname|hostname|lscpu|cat\s+/proc/(cpuinfo|version)|nproc|free|df)\b`),
		CommandClassification{models.SeverityLow, "Discovery", "T1082"}},
	{regexp.MustCompile(`(?i)^\s*(whoami|id|w|who|last)\b`),
		CommandClassification{models.SeverityLow, "Discovery", "T1033"}},
	{regexp.MustCompile(`(?i)^\s*(ifconfig|ip\s+a|ip\s+addr|netstat|ss\s|arp)\b`),
		CommandClassification{models.SeverityLow, "Discovery", "T1016"}},
	{regexp.MustCompile(`(?i)^\s*(ps|top)\b`),
		CommandClassification{models.SeverityLow, "Discovery", "T1057"}},
}

// ClassifyCommand maps a shell command onto severity and MITRE ATT&CK.
func ClassifyCommand(cmd string) CommandClassification {
	for _, r := range commandRules {
		if r.re.MatchString(cmd) {
			return r.cls
		}
	}
	return CommandClassification{models.SeverityMedium, "Execution", "T1059"}
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool { return &b }
