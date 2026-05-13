package models

import (
	"time"

	"github.com/google/uuid"
)

// Attacker represents a unique attacker profile derived from fingerprinting.
type Attacker struct {
	ID             uuid.UUID              `json:"id"`
	FirstSeenAt    time.Time              `json:"first_seen_at"`
	LastSeenAt     time.Time              `json:"last_seen_at"`
	IPs            []string               `json:"ips"`
	Fingerprint    string                 `json:"fingerprint"` // Behavioral signature
	Sophistication string                 `json:"sophistication"`
	TotalSessions  int                    `json:"total_sessions"`
	ThreatScore    int                    `json:"threat_score"`
	Labels         []string               `json:"labels"`
	Metadata       map[string]interface{} `json:"metadata"`
}

// UpdateFingerprint updates the session with intelligence findings.
func (s *Session) UpdateFingerprint(hash string, sophistication string, score int) {
	s.ThreatScore = score
	s.Fingerprint = hash
	s.Sophistication = sophistication
	// Add to tags as well for searchability
	s.Tags = append(s.Tags, "fp:"+hash, "soph:"+sophistication)
}
