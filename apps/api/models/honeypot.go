package models

import (
	"time"

	"github.com/google/uuid"
)

// HoneypotType categorizes the underlying deception technology.
type HoneypotType string

const (
	HoneypotTypeCowrie     HoneypotType = "cowrie"
	HoneypotTypeOpenCanary HoneypotType = "opencanary"
	HoneypotTypeCustomAPI  HoneypotType = "custom_api"
	HoneypotTypeFakeAdmin  HoneypotType = "fake_admin"
)

// HoneypotStatus represents the operational state of a deceptive service.
type HoneypotStatus string

const (
	HoneypotStatusPending   HoneypotStatus = "pending"
	HoneypotStatusDeploying HoneypotStatus = "deploying"
	HoneypotStatusActive    HoneypotStatus = "active"
	HoneypotStatusDegraded  HoneypotStatus = "degraded"
	HoneypotStatusStopped   HoneypotStatus = "stopped"
	HoneypotStatusError     HoneypotStatus = "error"
	HoneypotStatusMutating  HoneypotStatus = "mutating"
)

// Protocol represents the network protocol a honeypot listens on.
type Protocol string

const (
	ProtocolSSH    Protocol = "ssh"
	ProtocolHTTP   Protocol = "http"
	ProtocolHTTPS  Protocol = "https"
	ProtocolFTP    Protocol = "ftp"
	ProtocolTelnet Protocol = "telnet"
	ProtocolSMTP   Protocol = "smtp"
	ProtocolRDP    Protocol = "rdp"
)

// Honeypot is the core domain object for a deployed deceptive service.
type Honeypot struct {
	ID               uuid.UUID              `json:"id" db:"id"`
	Name             string                 `json:"name" db:"name"`
	Type             HoneypotType           `json:"type" db:"type"`
	Protocol         Protocol               `json:"protocol" db:"protocol"`
	Status           HoneypotStatus         `json:"status" db:"status"`
	ContainerID      string                 `json:"container_id" db:"container_id"`
	ContainerName    string                 `json:"container_name" db:"container_name"`
	ImageName        string                 `json:"image_name" db:"image_name"`
	BindAddress      string                 `json:"bind_address" db:"bind_address"`
	ExternalPort     int                    `json:"external_port" db:"external_port"`
	InternalPort     int                    `json:"internal_port" db:"internal_port"`
	Config           map[string]interface{} `json:"config" db:"config"`
	Tags             []string               `json:"tags" db:"tags"`
	Description      string                 `json:"description" db:"description"`
	InteractionCount int64                  `json:"interaction_count" db:"interaction_count"`
	SessionCount     int64                  `json:"session_count" db:"session_count"`
	LastInteraction  *time.Time             `json:"last_interaction" db:"last_interaction"`
	DeployedAt       *time.Time             `json:"deployed_at" db:"deployed_at"`
	CreatedAt        time.Time              `json:"created_at" db:"created_at"`
	UpdatedAt        time.Time              `json:"updated_at" db:"updated_at"`
}

// DeploymentRequest is the input payload for provisioning a new deceptive service.
type DeploymentRequest struct {
	Name         string                 `json:"name" validate:"required,min=3,max=64"`
	Type         HoneypotType           `json:"type" validate:"required"`
	Protocol     Protocol               `json:"protocol" validate:"required"`
	ExternalPort int                    `json:"external_port" validate:"required,min=1,max=65535"`
	Description  string                 `json:"description"`
	Config       map[string]interface{} `json:"config"`
	Tags         []string               `json:"tags"`
}

// HoneypotSummary is a lightweight projection for list views.
type HoneypotSummary struct {
	ID               uuid.UUID      `json:"id"`
	Name             string         `json:"name"`
	Type             HoneypotType   `json:"type"`
	Protocol         Protocol       `json:"protocol"`
	Status           HoneypotStatus `json:"status"`
	ExternalPort     int            `json:"external_port"`
	InteractionCount int64          `json:"interaction_count"`
	SessionCount     int64          `json:"session_count"`
	LastInteraction  *time.Time     `json:"last_interaction"`
	DeployedAt       *time.Time     `json:"deployed_at"`
}

// DeceptionTemplate represents a pre-built honeypot configuration template.
type DeceptionTemplate struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Type        HoneypotType           `json:"type"`
	Protocol    Protocol               `json:"protocol"`
	ImageName   string                 `json:"image_name"`
	DefaultPort int                    `json:"default_port"`
	Config      map[string]interface{} `json:"config"`
	Tags        []string               `json:"tags"`
}
