package models

import (
	"time"

	"github.com/google/uuid"
)

// EventType categorizes the kind of interaction event from a deceptive service.
type EventType string

const (
	EventTypeConnection     EventType = "connection"
	EventTypeDisconnection  EventType = "disconnection"
	EventTypeAuthentication EventType = "authentication"
	EventTypeCommand        EventType = "command"
	EventTypeFileAccess     EventType = "file_access"
	EventTypeFileDownload   EventType = "file_download"
	EventTypePortScan       EventType = "port_scan"
	EventTypeHTTPRequest    EventType = "http_request"
	EventTypeCredential     EventType = "credential"
	EventTypeAlert          EventType = "alert"
	EventTypeCustom         EventType = "custom"
)

// Severity represents the threat severity of an event.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// TelemetryEvent is the normalized attacker interaction event.
// All honeypot adapters emit events in this unified schema.
type TelemetryEvent struct {
	ID          uuid.UUID              `json:"id" db:"id"`
	SessionID   uuid.UUID              `json:"session_id" db:"session_id"`
	HoneypotID  uuid.UUID              `json:"honeypot_id" db:"honeypot_id"`
	Source      string                 `json:"source" db:"source"` // cowrie, opencanary, custom
	EventType   EventType              `json:"event_type" db:"event_type"`
	Severity    Severity               `json:"severity" db:"severity"`
	AttackerIP  string                 `json:"attacker_ip" db:"attacker_ip"`
	Protocol    Protocol               `json:"protocol" db:"protocol"`
	Payload     map[string]interface{} `json:"payload" db:"payload"` // raw event data
	Command     string                 `json:"command,omitempty" db:"command"`
	Username    string                 `json:"username,omitempty" db:"username"`
	Password    string                 `json:"password,omitempty" db:"password"`
	FilePath    string                 `json:"file_path,omitempty" db:"file_path"`
	HTTPMethod  string                 `json:"http_method,omitempty" db:"http_method"`
	HTTPPath    string                 `json:"http_path,omitempty" db:"http_path"`
	UserAgent   string                 `json:"user_agent,omitempty" db:"user_agent"`
	MITRETactic string                 `json:"mitre_tactic,omitempty" db:"mitre_tactic"`
	MITRETech   string                 `json:"mitre_technique,omitempty" db:"mitre_technique"`
	// AuthSuccess is set for authentication events: true = login accepted, false = rejected.
	AuthSuccess *bool `json:"auth_success,omitempty" db:"auth_success"`
	// ClientVersion carries the attacker's client banner (e.g. SSH version string).
	// It is copied onto the session and not stored per event.
	ClientVersion string    `json:"client_version,omitempty" db:"-"`
	Raw           string    `json:"raw,omitempty" db:"raw"`
	Timestamp     time.Time `json:"timestamp" db:"timestamp"`
}

// RawIngestEvent is the envelope received from honeypot adapters before normalization.
type RawIngestEvent struct {
	Source     string                 `json:"source"`
	HoneypotID string                 `json:"honeypot_id"`
	Timestamp  time.Time              `json:"timestamp"`
	Data       map[string]interface{} `json:"data"`
	Raw        string                 `json:"raw"`
}

// Alert is a threat intelligence alert derived from one or more events.
type Alert struct {
	ID          uuid.UUID   `json:"id" db:"id"`
	SessionID   uuid.UUID   `json:"session_id" db:"session_id"`
	HoneypotID  uuid.UUID   `json:"honeypot_id" db:"honeypot_id"`
	Title       string      `json:"title" db:"title"`
	Description string      `json:"description" db:"description"`
	Severity    Severity    `json:"severity" db:"severity"`
	EventIDs    []uuid.UUID `json:"event_ids" db:"event_ids"`
	MITRETactic string      `json:"mitre_tactic,omitempty" db:"mitre_tactic"`
	MITRETech   string      `json:"mitre_technique,omitempty" db:"mitre_technique"`
	IsResolved  bool        `json:"is_resolved" db:"is_resolved"`
	CreatedAt   time.Time   `json:"created_at" db:"created_at"`
	ResolvedAt  *time.Time  `json:"resolved_at,omitempty" db:"resolved_at"`
}
