package intelligence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/phantommesh/api/models"
)

// Fingerprinter handles behavioral signature generation.
type Fingerprinter struct{}

func NewFingerprinter() *Fingerprinter {
	return &Fingerprinter{}
}

// Sophistication labels, ordered roughly from least to most dangerous.
const (
	SophUnknown     = "unknown_probe"
	SophScanner     = "automated_scanner"
	SophBruteForcer = "brute_forcer"
	SophInteractive = "interactive_human"
	SophPersistent  = "persistent_threat"
)

var scannerMarkers = []string{"zgrab", "masscan", "nmap", "nuclei", "nikto", "sqlmap", "gobuster", "dirbuster", "censys", "shodan"}
var automatedClientMarkers = []string{"libssh", "paramiko", "ssh-2.0-go", "asyncssh", "jsch", "python-requests", "curl/", "wget/", "go-http-client"}

// ComputeHash generates a behavioral signature for an attacker session.
// It combines client indicators (user agent, client version, protocol) with the
// ordered command sequence. Indicators are sorted so the hash is deterministic:
// the same tool running the same script yields the same hash from any IP.
// events must be in chronological order. Returns "" when there is nothing
// distinctive to fingerprint.
func (f *Fingerprinter) ComputeHash(s *models.Session, events []*models.TelemetryEvent) string {
	var indicators []string

	if s.UserAgent != "" {
		indicators = append(indicators, fmt.Sprintf("ua:%s", s.UserAgent))
	}
	if s.ClientVersion != "" {
		indicators = append(indicators, fmt.Sprintf("cv:%s", s.ClientVersion))
	}
	indicators = append(indicators, fmt.Sprintf("proto:%s", s.Protocol))

	var commands []string
	var paths []string
	for _, e := range events {
		if e.Command != "" {
			commands = append(commands, strings.TrimSpace(e.Command))
		}
		if e.HTTPPath != "" {
			paths = append(paths, e.HTTPMethod+" "+e.HTTPPath)
		}
	}
	if len(commands) > 0 {
		indicators = append(indicators, fmt.Sprintf("cmds:%s", strings.Join(commands, "|")))
	}
	if len(paths) > 0 {
		indicators = append(indicators, fmt.Sprintf("paths:%s", strings.Join(paths, "|")))
	}

	// Protocol alone says nothing about who the attacker is; without a client
	// banner, user agent, commands or paths there is no fingerprint to cluster on.
	if len(indicators) == 1 {
		return ""
	}

	sort.Strings(indicators)
	hash := sha256.Sum256([]byte(strings.Join(indicators, "::")))
	return hex.EncodeToString(hash[:])
}

// ClassifyAttacker determines the sophistication level of an attacker.
func (f *Fingerprinter) ClassifyAttacker(s *models.Session, events []*models.TelemetryEvent) string {
	ua := strings.ToLower(s.UserAgent)
	for _, m := range scannerMarkers {
		if strings.Contains(ua, m) {
			return SophScanner
		}
	}

	authCount, commandCount, scanCount := 0, 0, 0
	for _, e := range events {
		switch e.EventType {
		case models.EventTypeAuthentication:
			authCount++
		case models.EventTypeCommand:
			commandCount++
		case models.EventTypePortScan:
			scanCount++
		}
	}

	if commandCount > 0 {
		if len(events) > 50 || hasPersistence(events) {
			return SophPersistent
		}
		return SophInteractive
	}

	// Many authentication attempts and nothing else: brute force, on any protocol.
	if authCount >= 10 && authCount*10 >= len(events)*8 {
		return SophBruteForcer
	}

	if scanCount > 0 || isAutomatedClient(s) {
		return SophScanner
	}

	return SophUnknown
}

// CalculateThreatScore returns a 0-100 score based on behavior.
func (f *Fingerprinter) CalculateThreatScore(s *models.Session, events []*models.TelemetryEvent) int {
	score := 10 // baseline
	score += len(events) / 5

	for _, e := range events {
		switch e.EventType {
		case models.EventTypeAlert:
			score += 30
		case models.EventTypeFileDownload:
			score += 40
		case models.EventTypeCredential:
			score += 20
		case models.EventTypePortScan:
			score += 5
		case models.EventTypeAuthentication:
			if e.AuthSuccess != nil && *e.AuthSuccess {
				score += 15
			}
		case models.EventTypeCommand:
			score += 2
		}
		switch e.Severity {
		case models.SeverityCritical:
			score += 25
		case models.SeverityHigh:
			score += 5
		}
	}

	if score > 100 {
		return 100
	}
	return score
}

// BuildProfile derives the stored fingerprint profile for a session.
func (f *Fingerprinter) BuildProfile(s *models.Session, events []*models.TelemetryEvent) *models.AttackerFingerprint {
	ttpSet := map[string]bool{}
	capSet := map[string]bool{}
	for _, e := range events {
		if e.MITRETech != "" {
			ttpSet[e.MITRETech] = true
		}
		switch e.EventType {
		case models.EventTypeCommand:
			capSet["shell_interaction"] = true
		case models.EventTypeFileDownload:
			capSet["tool_transfer"] = true
		case models.EventTypePortScan:
			capSet["scanning"] = true
		case models.EventTypeAuthentication:
			capSet["credential_attack"] = true
		case models.EventTypeHTTPRequest:
			capSet["web_reconnaissance"] = true
		}
	}
	if hasPersistence(events) {
		capSet["persistence"] = true
	}

	return &models.AttackerFingerprint{
		SessionID:      s.ID,
		AttackerIP:     s.AttackerIP,
		Fingerprint:    s.Fingerprint,
		Sophistication: s.Sophistication,
		ThreatScore:    s.ThreatScore,
		OSGuess:        guessOS(s),
		ToolGuess:      guessTool(s),
		TTPs:           sortedKeys(ttpSet),
		Capabilities:   sortedKeys(capSet),
		IsAutomated:    s.Sophistication == SophScanner || s.Sophistication == SophBruteForcer || isAutomatedClient(s),
		ActorCluster:   clusterID(s.Fingerprint),
		RiskLevel:      RiskLevel(s.ThreatScore),
		ComputedAt:     time.Now().UTC(),
	}
}

// RiskLevel maps a threat score onto low / medium / high / critical.
func RiskLevel(score int) string {
	switch {
	case score >= 80:
		return "critical"
	case score >= 60:
		return "high"
	case score >= 30:
		return "medium"
	default:
		return "low"
	}
}

func clusterID(fingerprint string) string {
	if len(fingerprint) < 12 {
		return fingerprint
	}
	return "cluster-" + fingerprint[:12]
}

func hasPersistence(events []*models.TelemetryEvent) bool {
	for _, e := range events {
		if strings.HasPrefix(e.MITRETactic, "Persistence") {
			return true
		}
	}
	return false
}

func isAutomatedClient(s *models.Session) bool {
	probe := strings.ToLower(s.ClientVersion + " " + s.UserAgent)
	for _, m := range automatedClientMarkers {
		if strings.Contains(probe, m) {
			return true
		}
	}
	return false
}

func guessTool(s *models.Session) string {
	probe := strings.ToLower(s.ClientVersion + " " + s.UserAgent)
	for _, m := range append(append([]string{}, scannerMarkers...), automatedClientMarkers...) {
		if strings.Contains(probe, m) {
			return strings.TrimSuffix(m, "/")
		}
	}
	switch {
	case strings.Contains(probe, "openssh"):
		return "openssh"
	case strings.Contains(probe, "putty"):
		return "putty"
	case strings.Contains(probe, "mozilla"):
		return "browser"
	}
	return ""
}

func guessOS(s *models.Session) string {
	probe := strings.ToLower(s.ClientVersion + " " + s.UserAgent)
	switch {
	case strings.Contains(probe, "windows") || strings.Contains(probe, "putty"):
		return "windows"
	case strings.Contains(probe, "mac os") || strings.Contains(probe, "darwin"):
		return "macos"
	case strings.Contains(probe, "ubuntu") || strings.Contains(probe, "debian") || strings.Contains(probe, "linux"):
		return "linux"
	}
	return ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
