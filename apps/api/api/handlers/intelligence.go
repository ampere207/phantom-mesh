package handlers

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"go.uber.org/zap"

	apierrors "github.com/phantommesh/api/core/errors"
	"github.com/phantommesh/api/repositories"
)

// IntelligenceHandler serves aggregated threat intelligence and exports.
type IntelligenceHandler struct {
	log         *zap.Logger
	intel       *repositories.IntelRepository
	sessionRepo *repositories.SessionRepository
	neo4j       *repositories.Neo4jClient
	aiEnabled   bool
}

func NewIntelligenceHandler(log *zap.Logger, intel *repositories.IntelRepository, sessionRepo *repositories.SessionRepository, neo4j *repositories.Neo4jClient, aiEnabled bool) *IntelligenceHandler {
	return &IntelligenceHandler{log: log, intel: intel, sessionRepo: sessionRepo, neo4j: neo4j, aiEnabled: aiEnabled}
}

// Summary GET /api/v1/intelligence/summary
func (h *IntelligenceHandler) Summary(c *fiber.Ctx) error {
	summary, err := h.intel.Summary(c.Context())
	if err != nil {
		h.log.Error("building intelligence summary", zap.Error(err))
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{"summary": summary, "ai_enabled": h.aiEnabled})
}

// Attacker GET /api/v1/intelligence/attackers/:ip — sessions plus graph relationships.
func (h *IntelligenceHandler) Attacker(c *fiber.Ctx) error {
	ip := net.ParseIP(c.Params("ip"))
	if ip == nil {
		return respondError(c, apierrors.BadRequest("invalid IP address"))
	}
	ipStr := ip.String()

	sessions, err := h.sessionRepo.ListByIP(c.Context(), ipStr, 50)
	if err != nil {
		return respondError(c, apierrors.Internal(err))
	}

	sharedTargets, err := h.neo4j.GetRelatedAttackers(c.Context(), ipStr)
	if err != nil {
		h.log.Warn("graph: related attackers", zap.Error(err))
		sharedTargets = []string{}
	}
	sameFingerprint, err := h.neo4j.GetFingerprintSiblings(c.Context(), ipStr)
	if err != nil {
		h.log.Warn("graph: fingerprint siblings", zap.Error(err))
		sameFingerprint = []string{}
	}

	return c.JSON(fiber.Map{
		"ip":                     ipStr,
		"sessions":               sessions,
		"related_by_target":      sharedTargets,
		"related_by_fingerprint": sameFingerprint,
	})
}

// SessionPath GET /api/v1/sessions/:id/path — the attacker's path through the mesh (Neo4j).
func (h *IntelligenceHandler) SessionPath(c *fiber.Ctx) error {
	id, err := parseUUID(c, "id")
	if err != nil {
		return respondError(c, apierrors.BadRequest("invalid session ID"))
	}
	path, err := h.neo4j.GetAttackPath(c.Context(), id.String())
	if err != nil {
		h.log.Warn("graph: attack path", zap.Error(err))
		return respondError(c, apierrors.Internal(err))
	}
	return c.JSON(fiber.Map{"path": path})
}

// stixNamespace makes STIX IDs deterministic: the same IP or technique always maps
// to the same object ID, so repeated exports update rather than duplicate.
var stixNamespace = uuid.MustParse("6f0e2c1a-8a1b-4d55-9b2e-7c3f1f0a9e11")

func stixID(kind, key string) string {
	return kind + "--" + uuid.NewSHA1(stixNamespace, []byte(kind+":"+key)).String()
}

func stixTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func mitreURL(technique string) string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(technique, ".", "/") + "/"
}

// ExportSTIX GET /api/v1/intelligence/export/stix — STIX 2.1 bundle of attacker
// indicators and the ATT&CK techniques they were seen using, for TAXII servers,
// SIEMs and threat-intel platforms.
func (h *IntelligenceHandler) ExportSTIX(c *fiber.Ctx) error {
	attackers, err := h.intel.TopAttackers(c.Context(), 1000)
	if err != nil {
		return respondError(c, apierrors.Internal(err))
	}
	techniquesByIP, err := h.intel.TechniquesForIPs(c.Context())
	if err != nil {
		return respondError(c, apierrors.Internal(err))
	}

	now := stixTime(time.Now())
	identityID := stixID("identity", "phantommesh")
	objects := []map[string]interface{}{{
		"type": "identity", "spec_version": "2.1", "id": identityID,
		"created": now, "modified": now,
		"name": "PhantomMesh Deception Platform", "identity_class": "system",
	}}

	patterns := map[string]bool{}
	for _, a := range attackers {
		ip := net.ParseIP(a.IP)
		if ip == nil {
			continue
		}
		obsType := "ipv4-addr"
		if ip.To4() == nil {
			obsType = "ipv6-addr"
		}
		indicatorID := stixID("indicator", a.IP)
		labels := []string{"honeypot"}
		if a.Sophistication != "" {
			labels = append(labels, a.Sophistication)
		}
		objects = append(objects, map[string]interface{}{
			"type": "indicator", "spec_version": "2.1", "id": indicatorID,
			"created": stixTime(a.FirstSeen), "modified": stixTime(a.LastSeen),
			"created_by_ref":  identityID,
			"name":            "Honeypot attacker " + a.IP,
			"description":     fmt.Sprintf("Interacted with %d PhantomMesh honeypot(s) across %d session(s), %d events. Max threat score %d/100.", a.Honeypots, a.Sessions, a.Events, a.MaxThreatScore),
			"indicator_types": []string{"malicious-activity"},
			"pattern":         fmt.Sprintf("[%s:value = '%s']", obsType, a.IP),
			"pattern_type":    "stix",
			"valid_from":      stixTime(a.FirstSeen),
			"confidence":      a.MaxThreatScore,
			"labels":          labels,
		})

		for _, t := range techniquesByIP[a.IP] {
			patternID := stixID("attack-pattern", t.Technique)
			if !patterns[t.Technique] {
				patterns[t.Technique] = true
				objects = append(objects, map[string]interface{}{
					"type": "attack-pattern", "spec_version": "2.1", "id": patternID,
					"created": now, "modified": now,
					"name": fmt.Sprintf("%s (%s)", t.Technique, t.Tactic),
					"external_references": []map[string]string{{
						"source_name": "mitre-attack", "external_id": t.Technique, "url": mitreURL(t.Technique),
					}},
				})
			}
			objects = append(objects, map[string]interface{}{
				"type": "relationship", "spec_version": "2.1",
				"id":      stixID("relationship", a.IP+"->"+t.Technique),
				"created": now, "modified": now,
				"relationship_type": "indicates",
				"source_ref":        indicatorID,
				"target_ref":        patternID,
				"description":       fmt.Sprintf("Observed %d time(s)", t.Count),
			})
		}
	}

	bundle := map[string]interface{}{
		"type":    "bundle",
		"id":      "bundle--" + uuid.New().String(),
		"objects": objects,
	}
	c.Set(fiber.HeaderContentDisposition, `attachment; filename="phantommesh-stix-bundle.json"`)
	return c.JSON(bundle)
}
