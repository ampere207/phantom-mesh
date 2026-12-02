package handlers

import (
	"fmt"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/repositories"
)

// TopologyHandler builds the React Flow graph payload from live infrastructure state.
type TopologyHandler struct {
	log          *zap.Logger
	honeypotRepo *repositories.HoneypotRepository
	sessionRepo  *repositories.SessionRepository
}

func NewTopologyHandler(
	log *zap.Logger,
	honeypotRepo *repositories.HoneypotRepository,
	sessionRepo *repositories.SessionRepository,
) *TopologyHandler {
	return &TopologyHandler{
		log:          log,
		honeypotRepo: honeypotRepo,
		sessionRepo:  sessionRepo,
	}
}

// GetGraph GET /api/v1/topology
// Returns a React Flow-compatible graph payload with honeypot nodes,
// attacker nodes, and interaction edges.
func (h *TopologyHandler) GetGraph(c *fiber.Ctx) error {
	honeypots, err := h.honeypotRepo.List(c.Context())
	if err != nil {
		h.log.Error("topology: listing honeypots", zap.Error(err))
		return c.Status(500).JSON(fiber.Map{"error": "failed to build topology"})
	}

	activeSessions, err := h.sessionRepo.ListActive(c.Context())
	if err != nil {
		h.log.Warn("topology: listing active sessions", zap.Error(err))
		activeSessions = nil
	}

	graph := buildTopologyGraph(honeypots, activeSessions)
	return c.JSON(graph)
}

// buildTopologyGraph constructs the full node + edge graph for the frontend.
func buildTopologyGraph(
	honeypots []*models.Honeypot,
	sessions []*models.Session,
) *models.TopologyGraph {
	graph := &models.TopologyGraph{
		Nodes: []models.TopologyNode{},
		Edges: []models.TopologyEdge{},
	}

	// Internet gateway node.
	internetID := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	graph.Nodes = append(graph.Nodes, models.TopologyNode{
		ID:       internetID,
		Label:    "Internet",
		Type:     models.NodeTypeInternet,
		Status:   "active",
		Metadata: map[string]interface{}{},
		Position: models.TopologyPosition{X: 400, Y: 50},
	})

	// Honeypot nodes — lay out in a row below the internet node.
	for i, hp := range honeypots {
		x := float64(100 + (i * 280))
		y := 200.0

		statusStr := string(hp.Status)
		graph.Nodes = append(graph.Nodes, models.TopologyNode{
			ID:     hp.ID,
			Label:  hp.Name,
			Type:   models.NodeTypeHoneypot,
			Status: statusStr,
			Metadata: map[string]interface{}{
				"type":              string(hp.Type),
				"protocol":          string(hp.Protocol),
				"port":              hp.ExternalPort,
				"interaction_count": hp.InteractionCount,
				"session_count":     hp.SessionCount,
			},
			Position: models.TopologyPosition{X: x, Y: y},
		})
	}

	// Attacker nodes — unique IPs from active sessions.
	attackerPositions := make(map[string]models.TopologyPosition)
	attackerIDs := make(map[string]uuid.UUID)

	for i, s := range sessions {
		ip := s.AttackerIP
		if _, exists := attackerPositions[ip]; !exists {
			// Place attacker nodes above the internet node.
			x := float64(100 + (i * 220))
			attackerPositions[ip] = models.TopologyPosition{X: x, Y: -150}
			attackerID := uuid.New()
			attackerIDs[ip] = attackerID

			graph.Nodes = append(graph.Nodes, models.TopologyNode{
				ID:     attackerID,
				Label:  ip,
				Type:   models.NodeTypeAttacker,
				Status: string(s.Status),
				Metadata: map[string]interface{}{
					"threat_score": s.ThreatScore,
					"protocol":     string(s.Protocol),
					"country":      s.GeoCountry,
				},
				Position: attackerPositions[ip],
			})

			// Edge: attacker → internet.
			graph.Edges = append(graph.Edges, models.TopologyEdge{
				ID:     fmt.Sprintf("e-atk-%s-inet", ip),
				Source: attackerID,
				Target: internetID,
				Type:   models.EdgeTypeConnection,
				Label:  "inbound",
				Weight: 1,
			})
		}

		// Edge: internet → honeypot (active attack).
		graph.Edges = append(graph.Edges, models.TopologyEdge{
			ID:     fmt.Sprintf("e-inet-%s", s.ID.String()),
			Source: internetID,
			Target: s.HoneypotID,
			Type:   models.EdgeTypeAttack,
			Label:  string(s.Protocol),
			Weight: int(s.ThreatScore),
		})
	}

	return graph
}
