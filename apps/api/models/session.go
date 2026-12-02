package models

import (
	"time"

	"github.com/google/uuid"
)

// SessionStatus represents the lifecycle state of an attacker session.
type SessionStatus string

const (
	SessionStatusActive     SessionStatus = "active"
	SessionStatusClosed     SessionStatus = "closed"
	SessionStatusSuspicious SessionStatus = "suspicious"
	SessionStatusBlocked    SessionStatus = "blocked"
)

// Session represents a single attacker interaction session with a honeypot.
type Session struct {
	ID                uuid.UUID     `json:"id" db:"id"`
	HoneypotID        uuid.UUID     `json:"honeypot_id" db:"honeypot_id"`
	AttackerIP        string        `json:"attacker_ip" db:"attacker_ip"`
	AttackerPort      int           `json:"attacker_port" db:"attacker_port"`
	Protocol          Protocol      `json:"protocol" db:"protocol"`
	Status            SessionStatus `json:"status" db:"status"`
	Username          string        `json:"username" db:"username"`
	Password          string        `json:"password" db:"password"`
	ClientVersion     string        `json:"client_version" db:"client_version"`
	UserAgent         string        `json:"user_agent" db:"user_agent"`
	GeoCountry        string        `json:"geo_country" db:"geo_country"`
	GeoCity           string        `json:"geo_city" db:"geo_city"`
	ASN               string        `json:"asn" db:"asn"`
	ASNOrg            string        `json:"asn_org" db:"asn_org"`
	ThreatScore       int           `json:"threat_score" db:"threat_score"`
	Fingerprint       string        `json:"fingerprint" db:"fingerprint"` // behavioral hash
	Sophistication    string        `json:"sophistication" db:"sophistication"`
	BehavioralSummary string        `json:"behavioral_summary" db:"behavioral_summary"`
	Tags              []string      `json:"tags" db:"tags"`
	EventCount        int64         `json:"event_count" db:"event_count"`
	StartedAt         time.Time     `json:"started_at" db:"started_at"`
	LastActivityAt    time.Time     `json:"last_activity_at" db:"last_activity_at"`
	ClosedAt          *time.Time    `json:"closed_at" db:"closed_at"`
	Duration          *int64        `json:"duration_seconds" db:"duration_seconds"`
}

// AttackerFingerprint holds derived behavioral and network fingerprint data.
type AttackerFingerprint struct {
	SessionID      uuid.UUID `json:"session_id"`
	AttackerIP     string    `json:"attacker_ip"`
	Fingerprint    string    `json:"fingerprint"`
	Sophistication string    `json:"sophistication"`
	ThreatScore    int       `json:"threat_score"`
	OSGuess        string    `json:"os_guess"`
	ToolGuess      string    `json:"tool_guess"`
	TTPs           []string  `json:"ttps"` // MITRE ATT&CK technique IDs
	Capabilities   []string  `json:"capabilities"`
	IsAutomated    bool      `json:"is_automated"`
	IsKnownActor   bool      `json:"is_known_actor"`
	ActorCluster   string    `json:"actor_cluster"`
	RiskLevel      string    `json:"risk_level"` // low, medium, high, critical
	ComputedAt     time.Time `json:"computed_at"`
}

// SessionSummary is a lightweight projection for list views and topology.
type SessionSummary struct {
	ID             uuid.UUID     `json:"id"`
	HoneypotID     uuid.UUID     `json:"honeypot_id"`
	AttackerIP     string        `json:"attacker_ip"`
	Protocol       Protocol      `json:"protocol"`
	Status         SessionStatus `json:"status"`
	ThreatScore    int           `json:"threat_score"`
	EventCount     int64         `json:"event_count"`
	StartedAt      time.Time     `json:"started_at"`
	LastActivityAt time.Time     `json:"last_activity_at"`
}
