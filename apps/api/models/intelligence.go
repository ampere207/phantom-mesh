package models

import "time"

// IntelligenceSummary is the aggregate view behind the Intelligence page.
type IntelligenceSummary struct {
	UniqueAttackers int                  `json:"unique_attackers"`
	TotalSessions   int                  `json:"total_sessions"`
	ActiveSessions  int                  `json:"active_sessions"`
	TotalEvents     int64                `json:"total_events"`
	OpenAlerts      int                  `json:"open_alerts"`
	Sophistication  []LabelCount         `json:"sophistication"`
	Techniques      []TechniqueCount     `json:"techniques"`
	EventTypes      []LabelCount         `json:"event_types"`
	TopAttackers    []AttackerProfile    `json:"top_attackers"`
	Clusters        []FingerprintCluster `json:"clusters"`
	TopCredentials  []CredentialCount    `json:"top_credentials"`
	TopCommands     []LabelCount         `json:"top_commands"`
	GeneratedAt     time.Time            `json:"generated_at"`
}

// LabelCount is a generic (label, count) pair.
type LabelCount struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// TechniqueCount is how often a MITRE ATT&CK technique was observed.
type TechniqueCount struct {
	Technique string `json:"technique"`
	Tactic    string `json:"tactic"`
	Count     int64  `json:"count"`
}

// AttackerProfile aggregates every session seen from one source IP.
type AttackerProfile struct {
	IP             string    `json:"ip"`
	Sessions       int       `json:"sessions"`
	Events         int64     `json:"events"`
	MaxThreatScore int       `json:"max_threat_score"`
	Sophistication string    `json:"sophistication"`
	Country        string    `json:"country"`
	ASNOrg         string    `json:"asn_org"`
	Honeypots      int       `json:"honeypots"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
}

// FingerprintCluster groups sessions that share a behavioral fingerprint —
// usually the same tool or script run from several IPs.
type FingerprintCluster struct {
	Fingerprint    string   `json:"fingerprint"`
	Sophistication string   `json:"sophistication"`
	Sessions       int      `json:"sessions"`
	IPs            []string `json:"ips"`
	MaxThreatScore int      `json:"max_threat_score"`
}

// CredentialCount is how often a username/password pair was tried.
type CredentialCount struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Count    int64  `json:"count"`
}
