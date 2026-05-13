package intelligence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/phantommesh/api/models"
)

// Fingerprinter handles behavioral signature generation.
type Fingerprinter struct{}

func NewFingerprinter() *Fingerprinter {
	return &Fingerprinter{}
}

// ComputeHash generates a unique behavioral signature for an attacker session.
// It combines static indicators (JA3, User-Agent) with dynamic behavioral traits.
func (f *Fingerprinter) ComputeHash(s *models.Session, events []*models.TelemetryEvent) string {
	var indicators []string

	// 1. Client Indicators
	if s.UserAgent != "" {
		indicators = append(indicators, fmt.Sprintf("ua:%s", s.UserAgent))
	}
	if s.ClientVersion != "" {
		indicators = append(indicators, fmt.Sprintf("cv:%s", s.ClientVersion))
	}

	// 2. Protocol & Target indicators
	indicators = append(indicators, fmt.Sprintf("proto:%s", s.Protocol))

	// 3. Behavioral Patterns (Command sequence hash)
	if len(events) > 0 {
		var commands []string
		for _, e := range events {
			if e.Command != "" {
				commands = append(commands, e.Command)
			}
		}
		if len(commands) > 0 {
			indicators = append(indicators, fmt.Sprintf("cmds:%s", strings.Join(commands, "|")))
		}
	}

	// Sort indicators for deterministic hashing
	sort.Strings(indicators)
	
	raw := strings.Join(indicators, "::")
	hash := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(hash[:])
}

// ClassifyAttacker determines the sophistication level of an attacker.
func (f *Fingerprinter) ClassifyAttacker(s *models.Session, events []*models.TelemetryEvent) string {
	// Simple heuristic classification
	
	// Check for automated tools in user-agent
	ua := strings.ToLower(s.UserAgent)
	if strings.Contains(ua, "zgrab") || strings.Contains(ua, "masscan") || strings.Contains(ua, "nmap") {
		return "automated_scanner"
	}

	// Check for rapid failed login attempts (Brute Force)
	if len(events) > 10 && s.Protocol == models.ProtocolSSH {
		isBrute := true
		for _, e := range events {
			if e.EventType != models.EventTypeAuthentication {
				isBrute = false
				break
			}
		}
		if isBrute {
			return "brute_forcer"
		}
	}

	// Check for command execution (Interactive)
	hasCommands := false
	for _, e := range events {
		if e.EventType == models.EventTypeCommand {
			hasCommands = true
			break
		}
	}

	if hasCommands {
		if len(events) > 50 {
			return "persistent_threat"
		}
		return "interactive_human"
	}

	return "unknown_probe"
}

// CalculateThreatScore returns a 0-100 score based on behavior.
func (f *Fingerprinter) CalculateThreatScore(s *models.Session, events []*models.TelemetryEvent) int {
	score := 10 // baseline

	// Incremental scores
	score += len(events) / 5 // +1 for every 5 events
	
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
		}
	}

	if score > 100 {
		return 100
	}
	return score
}
