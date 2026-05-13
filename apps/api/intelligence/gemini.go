package intelligence

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/phantommesh/api/models"
)

// GeminiService handles AI-powered behavioral enrichment.
type GeminiService struct {
	apiKey string
}

func NewGeminiService() *GeminiService {
	return &GeminiService{
		apiKey: os.Getenv("GEMINI_API_KEY"),
	}
}

// SummarizeSession generates a high-level narrative of an attacker's interactions.
func (g *GeminiService) SummarizeSession(ctx context.Context, session *models.Session, events []*models.TelemetryEvent) (string, error) {
	if g.apiKey == "" {
		return "Gemini API key not configured. Skipping behavioral summary.", nil
	}

	// Prepare the prompt with session context and event timeline
	var timeline []string
	for _, e := range timelineEvents(events) {
		timeline = append(timeline, fmt.Sprintf("- [%s] %s: %s", e.Timestamp.Format("15:04:05"), e.EventType, e.Command))
	}

	_ = fmt.Sprintf(`
Analyze the following attacker session and provide a concise (2-3 sentence) operational summary.
Target Protocol: %s
Attacker IP: %s

Timeline:
%s

Focus on the attacker's intent and specific techniques observed.
`, session.Protocol, session.AttackerIP, strings.Join(timeline, "\n"))

	// In a real implementation, we would call the Gemini API here.
	return g.simulateSummary(session, events), nil
}

func (g *GeminiService) simulateSummary(s *models.Session, events []*models.TelemetryEvent) string {
	if len(events) == 0 {
		return "Session initiated. No significant activity recorded yet."
	}
	
	lastEvent := events[len(events)-1]
	return fmt.Sprintf("Attacker from %s demonstrated activity targeting the %s service. Primary interaction involves %s.", 
		s.AttackerIP, s.Protocol, lastEvent.EventType)
}

func timelineEvents(events []*models.TelemetryEvent) []*models.TelemetryEvent {
	// Simple helper to get the last 10 events for the prompt context
	if len(events) > 10 {
		return events[len(events)-10:]
	}
	return events
}
