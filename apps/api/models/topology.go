package models

import "github.com/google/uuid"

// TopologyNode represents a node in the infrastructure mesh graph.
type TopologyNode struct {
	ID       uuid.UUID              `json:"id"`
	Label    string                 `json:"label"`
	Type     TopologyNodeType       `json:"type"`
	Status   string                 `json:"status"`
	Metadata map[string]interface{} `json:"metadata"`
	Position TopologyPosition       `json:"position"`
}

// TopologyNodeType classifies nodes in the mesh visualization.
type TopologyNodeType string

const (
	NodeTypeHoneypot TopologyNodeType = "honeypot"
	NodeTypeAttacker TopologyNodeType = "attacker"
	NodeTypeGateway  TopologyNodeType = "gateway"
	NodeTypeInternet TopologyNodeType = "internet"
)

// TopologyEdge represents a connection or interaction between two topology nodes.
type TopologyEdge struct {
	ID     string           `json:"id"`
	Source uuid.UUID        `json:"source"`
	Target uuid.UUID        `json:"target"`
	Type   TopologyEdgeType `json:"type"`
	Label  string           `json:"label"`
	Weight int              `json:"weight"`
}

// TopologyEdgeType classifies interaction edges.
type TopologyEdgeType string

const (
	EdgeTypeConnection   TopologyEdgeType = "connection"
	EdgeTypeAttack       TopologyEdgeType = "attack"
	EdgeTypeLateral      TopologyEdgeType = "lateral_movement"
	EdgeTypeExfiltration TopologyEdgeType = "exfiltration"
)

// TopologyPosition is the visual layout position for React Flow rendering.
type TopologyPosition struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// TopologyGraph is the full graph payload sent to the frontend.
type TopologyGraph struct {
	Nodes []TopologyNode `json:"nodes"`
	Edges []TopologyEdge `json:"edges"`
}
